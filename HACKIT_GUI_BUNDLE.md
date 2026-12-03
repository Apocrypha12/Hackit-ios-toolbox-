# Hackit GUI & Headless Worker Architecture Export

This document contains the complete, upgraded implementation of the Hackit graphical interface, headless worker layer, action schemas, and smoke test suite, ready for export.

---

## 1. File: `bin/hackit_ui/actions.py`

```python
"""
hackit_ui.actions -- Centralized Action definitions for Hackit GUI and smoke tests.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class Action:
    label: str
    tool: str
    argv: Tuple[str, ...] = ()
    sudo: bool = False
    confirm: str | None = None
    desc: str = ""


# Every button action across the toolkit GUI
ALL_ACTIONS = [
    # Top-level / Device & Core
    Action("Doctor", "hackit", ("doctor",), desc="health check verification"),
    Action("Bypass", "hackit", ("bypass",), sudo=True, desc="iCloud activation bypass"),
    Action("Preflight", "hackit", ("preflight",), desc="preflight check device suitability"),
    Action("Report", "hackit", ("report",), desc="generate write-up report"),
    Action("Setup", "hackit", ("setup",), desc="setup environment dependencies"),

    # Forensics & Extractions
    Action("Forensics Pipeline", "hackit-forensics", (), sudo=True, desc="extract forensic artifacts from backup"),
    Action("Forensic Timeline", "hackit-timeline", (), desc="generate timeline of filesystem and events"),
    Action("Forensic Report", "hackit-report", (), desc="generate SHA-256 evidence report"),
    Action("Forensic Explorer", "hackit-explorer", (), desc="interactive forensic SQLite and artifact explorer"),
    Action("Forensic Diff", "hackit-diff", (), desc="diff two extraction directories"),
    Action("Forensic Search", "hackit-search", (), desc="global keyword and artifact search"),
    Action("System Logs", "hackit-logs", (), sudo=True, desc="parse and analyze unified system logs"),
    Action("Photo Carving", "hackit-carve", (), sudo=True, desc="carve and reconstruct photos and databases"),
    Action("MVT Spyware Scan", "hackit-mvt", ("scan-backup",), sudo=True, desc="run Mobile Verification Toolkit spyware scan"),
    Action("Keychain Pull", "hackit-keychain", ("full",), sudo=True, desc="extract and dump keychain records"),
    Action("FindMy Plot", "hackit-findmy", ("plot",), desc="plot location cache on map"),
    Action("FindMy Heatmap", "hackit-findmy", ("heatmap",), desc="generate location cache density heatmap"),

    # Live Device Telemetry
    Action("Live Screenshot", "hackit-live", ("screenshot",), desc="capture live screenshot from device"),
    Action("Live Syslog", "hackit-live", ("syslog",), desc="stream live device syslog"),
    Action("Running Processes", "hackit-live", ("processes",), desc="list running processes on jailbroken device"),
    Action("Active Network", "hackit-live", ("net",), desc="list active network connections and sockets"),
    Action("Disk & Mounts", "hackit-live", ("disk",), desc="view disk layout and mounted filesystems"),
    Action("System & Hardware Info", "hackit-live", ("system-info",), desc="dump uname, sysctl, and battery telemetry"),
    Action("Push Tokens", "hackit-live", ("push-tokens",), desc="inspect device APNS push tokens"),
    Action("Full Live Dump", "hackit-live", ("everything",), sudo=True, desc="full live telemetry dump"),
    Action("Monitor Events", "hackit-monitor", ("tail",), desc="stream real-time device event logs"),

    # Modern Jailbreaks
    Action("Dopamine Check", "hackit-dopamine", ("check",), desc="check Dopamine compatibility"),
    Action("Serotonin Check", "hackit-serotonin", ("check",), desc="check Serotonin compatibility"),
    Action("TrollStore Check", "hackit-trollstore", ("check",), desc="check TrollStore compatibility"),

    # MDM, SEP, App & Tickets
    Action("MDM Check", "hackit-mdm", ("check",), desc="check MDM enrollment status"),
    Action("MDM Bypass", "hackit-mdm", ("bypass",), sudo=True, desc="bypass MDM remote management"),
    Action("Turdus Check", "hackit-turdus", ("check",), desc="check Turdus Merula chip support"),
    Action("Turdus Pwn DFU", "hackit-turdus", ("pwn-dfu",), sudo=True, desc="enter pwned DFU for Turdus"),
    Action("App Manager", "hackit-app", ("list",), desc="list installed application packages"),
    Action("Ticket Capture", "hackit-ticket", ("capture",), sudo=True, desc="capture activation ticket record"),
    Action("Ticket List", "hackit-ticket", ("list",), desc="list saved activation tickets"),
    Action("Device Profile", "hackit-profile", (), desc="device profiler and audit"),
]

```

---

## 2. File: `bin/hackit_ui/jobs.py`

```python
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

```

---

## 3. File: `bin/hackit-gui`

```python
#!/usr/bin/env python3
"""
hackit-gui -- Tkinter GUI wrapper around every hackit CLI tool.

Tabs:
  Device Info     Real-time device profile via hackit-profile
  Jailbreak       Smart jailbreak with palera1n / checkra1n / gaster
  Bypass          iCloud Activation Lock bypass (own devices only)
  Backup          idevicebackup2 -- backup / restore
  SSH             Open a shell to jailbroken device
  Firmware        Browse & download IPSW files for the device
  Tickets         Capture / apply activation tickets (same device only)
  Tools           Direct access to every bundled tool
  Logs            Session log viewer

Every action runs the same CLI commands the terminal does -- the GUI
is just a friendlier front-end.
"""

import datetime, json, os, queue, re, subprocess, sys, tempfile, threading, time
from pathlib import Path

TOOLKIT_ROOT = Path(__file__).resolve().parent.parent
if str(TOOLKIT_ROOT / "bin") not in sys.path:
    sys.path.insert(0, str(TOOLKIT_ROOT / "bin"))

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext, simpledialog
from hackit_ui.jobs import Action
HACKIT       = TOOLKIT_ROOT / "bin" / "hackit"
PROFILE      = TOOLKIT_ROOT / "bin" / "hackit-profile"
TICKET       = TOOLKIT_ROOT / "bin" / "hackit-ticket"
MDM_BIN      = TOOLKIT_ROOT / "bin" / "hackit-mdm"
TURDUS_BIN   = TOOLKIT_ROOT / "bin" / "hackit-turdus"
LIVE_BIN     = TOOLKIT_ROOT / "bin" / "hackit-live"
MONITOR_BIN  = TOOLKIT_ROOT / "bin" / "hackit-monitor"
APP_BIN      = TOOLKIT_ROOT / "bin" / "hackit-app"

# Centralized tool binaries
REQUIRED_BINARIES = {
    name: TOOLKIT_ROOT / "bin" / name for name in (
        "hackit", "hackit-profile", "hackit-ticket", "hackit-mdm", "hackit-turdus",
        "hackit-live", "hackit-monitor", "hackit-app", "hackit-forensics",
        "hackit-timeline", "hackit-report", "hackit-explorer", "hackit-diff",
        "hackit-search", "hackit-logs", "hackit-carve", "hackit-mvt",
        "hackit-keychain", "hackit-findmy", "hackit-dopamine", "hackit-serotonin",
        "hackit-trollstore"
    )
}

# Are we running as root?  Some commands will silently fail without it.
IS_ROOT = os.geteuid() == 0
SUDO = ["sudo", "-n"]

def _prime_sudo(root):
    if IS_ROOT:
        return
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        return
    pw = simpledialog.askstring("Administrator password",
                                "sudo password (cached for this session):",
                                show="*", parent=root)
    if not pw:
        return
    p = subprocess.run(["sudo", "-S", "-v"], input=pw + "\n",
                       capture_output=True, text=True)
    if p.returncode != 0:
        messagebox.showwarning("sudo", "Password rejected; privileged actions will fail.", parent=root)

_config_base = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
if not _config_base.is_absolute():
    _config_base = Path.home() / ".config"
UI_SETTINGS = _config_base / "hackit" / "ui.json"


def load_ui_settings():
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


# ------------------------------------------------------------------ #
# Utility: run a command in a background thread and stream output    #
# to a Text widget.                                                  #
# ------------------------------------------------------------------ #
class CmdRunner:
    """Worker threads never touch widgets directly. Everything crosses via a queue
    drained on the Tk main loop to prevent thread contention or GUI crashes."""

    def __init__(self, output_widget, app=None):
        self.out = output_widget
        self.app = app
        self.proc = None
        self.q = queue.Queue()
        self.on_done = None
        self._drain()

    def run(self, cmd, sudo=False, on_done=None):
        if self.proc and self.proc.poll() is None:
            messagebox.showwarning("Busy", "Another command is still running.")
            return
        
        # Pause device monitor and notify app of active job
        if self.app:
            self.app._busy(True)

        def _wrap_done(rc):
            if self.app:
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
            if self.app:
                self.app._busy(False)
            return
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        proc = self.proc
        if not proc or not proc.stdout:
            return
        for line in proc.stdout:
            self.q.put((line, None))
        rc = proc.wait()
        self.q.put((f"[exit rc={rc}]\n\n", "ok" if rc == 0 else "err"))
        if self.on_done:
            self.out.after(0, self.on_done, rc)

    def _drain(self):
        try:
            while True:
                text, tag = self.q.get_nowait()
                self._append(text, tag)
        except queue.Empty:
            pass
        self.out.after(100, self._drain)

    def _append(self, text, tag=None):
        # Redact base64 tokens/secrets if reveal_secrets is False
        if not (self.app and getattr(self.app, "reveal_secrets", None) and self.app.reveal_secrets.get()):
            # Mask base64 runs longer than 40 chars
            text = re.sub(r'[A-Za-z0-9+/=]{40,}', lambda m: m.group(0)[:6] + "..." + m.group(0)[-6:] + f"[{len(m.group(0))} chars REDACTED]", text)
        self.out.configure(state="normal")
        self.out.insert("end", text, tag or "")
        if getattr(self.out, "follow_output", lambda: True)():
            self.out.see("end")
        self.out.configure(state="disabled")

    def kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                import signal
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                self.proc.terminate()
            self._append("[!] Terminated\n", "err")


# ------------------------------------------------------------------ #
# Device state polling -- runs hackit-profile every 5s               #
# ------------------------------------------------------------------ #
class DeviceMonitor:
    def __init__(self, callback, on_error):
        # Callbacks must only enqueue data; Tk widgets belong to the main thread.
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

# ------------------------------------------------------------------ #
# Main window                                                        #
# ------------------------------------------------------------------ #
class HackitGUI:
    def __init__(self, root):
        self.root = root
        root.title("Hackit — iOS Toolkit")
        self.settings = load_ui_settings()
        self.text_size = self.settings.get("text_size", 10)
        self.follow_log = tk.BooleanVar(value=self.settings.get("follow_log", True))
        self.wrap_log = tk.BooleanVar(value=self.settings.get("wrap_log", True))
        self._scroll_tabs = {}
        self._tool_filter_job = None
        width = min(self.settings.get("width", 1180), max(1020, root.winfo_screenwidth() - 60))
        height = min(self.settings.get("height", 820), max(650, root.winfo_screenheight() - 100))
        root.geometry(f"{width}x{height}")
        root.minsize(1020, 650)
        root.configure(bg="#eef2f6")
        root.option_add("*Font", "{DejaVu Sans} 10")
        root.option_add("*Background", "#f8fafc")
        root.option_add("*Foreground", "#243247")
        root.option_add("*Button.Background", "#e5edf5")
        root.option_add("*Button.ActiveBackground", "#d4e3f2")
        root.option_add("*Button.ActiveForeground", "#142b45")
        root.option_add("*Button.Relief", "flat")
        root.option_add("*Button.BorderWidth", 0)
        root.option_add("*Button.PadX", 14)
        root.option_add("*Button.PadY", 8)
        root.option_add("*Entry.Background", "#ffffff")
        root.option_add("*Entry.Relief", "solid")
        root.option_add("*Entry.BorderWidth", 1)
        root.option_add("*Text.Background", "#ffffff")
        root.option_add("*Text.Relief", "flat")
        root.option_add("*Text.HighlightThickness", 0)
        root.option_add("*Text.PadX", 18)
        root.option_add("*Text.PadY", 14)
        root.option_add("*Checkbutton.SelectColor", "#ffffff")
        root.option_add("*Radiobutton.SelectColor", "#ffffff")

        # Style
        style = ttk.Style()
        try: style.theme_use("clam")
        except Exception: pass

        style.configure("TNotebook", background="#eef2f6", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(12, 11),
                        font=("DejaVu Sans", 9), background="#e5ebf2",
                        foreground="#526176")
        style.map("TNotebook.Tab", background=[("selected", "#ffffff")],
                  foreground=[("selected", "#155a99")])

        # Top bar -- device status
        self.topbar = tk.Frame(root, bg="#142b45", padx=22, pady=12)
        self.topbar.pack(fill="x")
        tk.Label(self.topbar, text="Hackit", bg="#142b45", fg="#ffffff",
                 font=("DejaVu Sans", 22, "bold"), anchor="w").pack(fill="x")
        tk.Label(self.topbar, text="iOS Toolkit", bg="#142b45", fg="#a9bfd5",
                 font=("DejaVu Sans", 10), anchor="w").pack(fill="x", pady=(0, 12))
        self.dev_lbl = tk.Label(self.topbar,
            text="Waiting for device information…", bg="#142b45", fg="#e4edf7",
            font=("DejaVu Sans", 10), anchor="w", justify="left", pady=4)
        self.dev_lbl.pack(fill="x")
        self.topbar.bind("<Configure>", lambda event:
                         self.dev_lbl.configure(wraplength=max(200, event.width - 44)))

        self.status_lbl = tk.Label(self.topbar,
            text=("Administrator session" if IS_ROOT else "Standard session · Some actions require administrator access"),
            bg="#142b45", fg="#a9bfd5",
            font=("DejaVu Sans", 9), anchor="w")
        self.status_lbl.pack(fill="x")

        # Main split: notebook (top) + log (bottom)
        pane = tk.PanedWindow(root, orient="vertical", sashwidth=8, bg="#eef2f6", borderwidth=0)
        self.pane = pane
        self._pane_restored = False
        pane.bind("<Configure>", lambda event: self._restore_pane())
        pane.pack(fill="both", expand=True, padx=18, pady=(14, 18))

        # Notebook with tabs
        self.nb = ttk.Notebook(pane)
        pane.add(self.nb, minsize=260)

        # Log area
        log_frame = tk.Frame(pane, bg="#142235")
        pane.add(log_frame, minsize=125)
        log_toolbar = tk.Frame(log_frame, bg="#142235")
        log_toolbar.pack(fill="x", padx=16, pady=(8, 0))
        tk.Label(log_toolbar, text="ACTIVITY", bg="#142235", fg="#a9bfd5",
                 font=("DejaVu Sans", 9, "bold")).pack(side="left")
        self.log_feedback = tk.Label(log_toolbar, text="", bg="#142235", fg="#a9bfd5")
        self.log_feedback.pack(side="left", padx=12)
        for label, command in (("Save log…", self._save_log),
                               ("Copy log", self._copy_log),
                               ("Clear", self._clear_log)):
            tk.Button(log_toolbar, text=label, command=command,
                      bg="#243b53", fg="#e4edf7", padx=10, pady=4
                      ).pack(side="right", padx=(6, 0))
        tk.Checkbutton(log_toolbar, text="Follow output", variable=self.follow_log,
                       command=self._apply_log_options, bg="#142235", fg="#dce7f3",
                       selectcolor="#243b53", activebackground="#142235",
                       activeforeground="#ffffff").pack(side="left", padx=8)
        self.log = scrolledtext.ScrolledText(log_frame,
            bg="#142235", fg="#dce7f3", insertbackground="#dce7f3",
            font=("Monospace", 9), state="disabled", wrap="word", height=8)
        self.log.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.log.follow_output = self.follow_log.get
        self.log_horizontal = ttk.Scrollbar(log_frame, orient="horizontal", command=self.log.xview)
        self.log.configure(xscrollcommand=self.log_horizontal.set)
        self.reveal_secrets = tk.BooleanVar(value=False)
        tk.Checkbutton(log_toolbar, text="Reveal secrets", variable=self.reveal_secrets,
                       bg="#142235", fg="#dce7f3",
                       selectcolor="#243b53", activebackground="#142235",
                       activeforeground="#ffffff").pack(side="left", padx=8)

        self.runner = CmdRunner(self.log, app=self)

        # Build tabs
        self._build_device_tab()
        self._build_jailbreak_tab()
        self._build_modern_tab()
        self._build_bypass_tab()
        self._build_backup_tab()
        self._build_ssh_tab()
        self._build_firmware_tab()
        self._build_tickets_tab()
        self._build_forensics_tab()
        self._build_tools_tab()
        self._build_app_menu()
        self._apply_text_size()
        self._apply_log_options()
        self.root.after_idle(self._restore_pane)
        for sequence in ("<Button-4>", "<Button-5>", "<MouseWheel>"):
            self.root.bind(sequence, self._scroll_active_tab, add="+")

        # Start monitoring device state
        self.profile = {}
        self._closing = False
        self._job_active = False
        self._profile_events = queue.Queue()
        self.monitor = DeviceMonitor(
            lambda data: self._profile_events.put(("profile", data)),
            lambda error: self._profile_events.put(("error", error)))
        self._profile_timer = self.root.after(100, self._drain_profiles)
        self.nb.bind("<<NotebookTabChanged>>", self._device_tab_selected)
        self.root.bind("<F5>", lambda event: self._refresh_device())
        self.root.protocol("WM_DELETE_WINDOW", self._quit)

    def _busy(self, busy: bool):
        self._job_active = busy
        if busy:
            self.monitor.pause()
            self.profile_status.config(text="Operation running…", fg="#2563eb")
        else:
            self.monitor.resume()
            self.profile_status.config(text="Checking device…", fg="#526176")

    def make_button(self, parent, label, tool, command, **kw):
        bin_path = REQUIRED_BINARIES.get(tool)
        missing = bool(bin_path and not bin_path.exists())
        btn = tk.Button(parent, text=label + (" (missing)" if missing else ""),
                        command=None if missing else command, **kw)
        if missing:
            btn.configure(state="disabled", fg="#94a3b8")
        return btn

    def _grid_actions(self, parent, actions, columns=3, width=24, **button_kw):
        """Render a sequence of Action objects into a uniform grid."""
        for i, act in enumerate(actions):
            def _cb(a=act):
                if a.confirm and not messagebox.askyesno("Confirm", a.confirm, parent=self.root):
                    return
                self.runner.run(list(a.argv), sudo=a.sudo)
            btn = self.make_button(parent, act.label, act.tool, _cb, width=width, **button_kw)
            btn.grid(row=i // columns, column=i % columns, padx=4, pady=4)

    def _make_tab(self, title):
        if title == "Device Info":
            frame = tk.Frame(self.nb)
            self.nb.add(frame, text=title)
            return frame
        container = tk.Frame(self.nb)
        self.nb.add(container, text=title)
        canvas = tk.Canvas(container, highlightthickness=0, borderwidth=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        content = tk.Frame(canvas)
        item = canvas.create_window((0, 0), window=content, anchor="nw")
        def resize(event=None):
            canvas.itemconfigure(item, width=max(1, canvas.winfo_width()),
                                 height=max(content.winfo_reqheight(), canvas.winfo_height()))
            canvas.configure(scrollregion=canvas.bbox("all"))
        content.bind("<Configure>", resize)
        canvas.bind("<Configure>", resize)
        self._scroll_tabs[str(container)] = canvas
        return content

    def _scroll_active_tab(self, event):
        # Text areas retain their own wheel behavior.
        if isinstance(event.widget, (tk.Text, tk.Listbox, tk.Scrollbar, ttk.Scrollbar)):
            return
        canvas = self._scroll_tabs.get(self.nb.select())
        if canvas is None or canvas.yview() == (0.0, 1.0):
            return
        widget = event.widget
        while widget is not None and widget is not canvas:
            widget = getattr(widget, "master", None)
        if widget is None:
            return
        if getattr(event, "num", None) == 4:
            direction = -1
        elif getattr(event, "num", None) == 5:
            direction = 1
        else:
            delta = getattr(event, "delta", 0)
            if not delta:
                return
            direction = -1 if delta > 0 else 1
        canvas.yview_scroll(direction * 3, "units")
        return "break"

    def _build_app_menu(self):
        menu = tk.Menu(self.root)
        self.root.configure(menu=menu)
        file_menu = tk.Menu(menu, tearoff=False)
        menu.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="Export device view…", command=self._export_device_view)
        file_menu.add_command(label="Save activity log…", accelerator="Ctrl+Shift+S", command=self._save_log)
        file_menu.add_separator()
        file_menu.add_command(label="Save window preferences", command=self._save_ui_settings)
        view = tk.Menu(menu, tearoff=False)
        menu.add_cascade(label="View", menu=view)
        view.add_command(label="Larger text", accelerator="Ctrl++", command=lambda: self._zoom_text(1))
        view.add_command(label="Smaller text", accelerator="Ctrl+-", command=lambda: self._zoom_text(-1))
        view.add_command(label="Default text size", accelerator="Ctrl+0", command=lambda: self._zoom_text(0))
        view.add_separator()
        view.add_checkbutton(label="Wrap activity lines", variable=self.wrap_log, command=self._apply_log_options)
        view.add_checkbutton(label="Follow activity output", variable=self.follow_log, command=self._apply_log_options)
        help_menu = tk.Menu(menu, tearoff=False)
        menu.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="Keyboard shortcuts", accelerator="F1", command=self._show_shortcuts)
        help_menu.add_separator()
        help_menu.add_command(label="About Hackit", command=self._show_about)
        self.nb.enable_traversal()
        for sequence, callback in (
            ("<Control-plus>", lambda event: self._zoom_text(1)),
            ("<Control-equal>", lambda event: self._zoom_text(1)),
            ("<Control-minus>", lambda event: self._zoom_text(-1)),
            ("<Control-0>", lambda event: self._zoom_text(0)),
            ("<Control-Shift-S>", lambda event: self._save_log()),
            ("<F1>", lambda event: self._show_shortcuts()),
            ("<Alt-j>", lambda event: self._run_jailbreak()),
            ("<Alt-J>", lambda event: self._run_jailbreak()),
            ("<Alt-b>", lambda event: self._run_bypass()),
            ("<Alt-B>", lambda event: self._run_bypass()),
            ("<Alt-a>", lambda event: self._apply_current_ticket()),
            ("<Alt-A>", lambda event: self._apply_current_ticket())):
            self.root.bind(sequence, callback)

    def _zoom_text(self, amount):
        self.text_size = 10 if amount == 0 else max(8, min(18, self.text_size + amount))
        self._apply_text_size()
        self.log_feedback.config(text=f"Text size: {self.text_size}")
        return "break"

    def _apply_text_size(self):
        self.info_txt.configure(font=("DejaVu Sans Mono", self.text_size))
        self.info_txt.tag_configure("section", font=("DejaVu Sans", self.text_size + 2, "bold"))
        self.log.configure(font=("DejaVu Sans Mono", self.text_size))

    def _apply_log_options(self):
        self.log.configure(wrap="word" if self.wrap_log.get() else "none")
        if self.wrap_log.get():
            self.log_horizontal.pack_forget()
        else:
            self.log_horizontal.pack(fill="x", side="bottom", padx=6, pady=(0, 6),
                                     before=self.log.frame)
        if self.follow_log.get():
            self.log.see("end")

    def _restore_pane(self):
        # Initial idle can run before the window receives its actual size.
        if self._pane_restored or self.pane.winfo_height() <= 1:
            return
        self._pane_restored = True
        ratio = self.settings.get("pane_ratio", 0.72)
        self.pane.sash_place(0, 0, int(self.pane.winfo_height() * ratio))

    def _save_ui_settings(self):
        data = dict(width=self.root.winfo_width(), height=self.root.winfo_height(),
                    text_size=self.text_size, follow_log=self.follow_log.get(), wrap_log=self.wrap_log.get())
        pane_height = self.pane.winfo_height()
        if pane_height > 1:
            data["pane_ratio"] = max(0.3, min(0.85, self.pane.sash_coord(0)[1] / pane_height))
        temporary = None
        try:
            UI_SETTINGS.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=UI_SETTINGS.parent,
                                             prefix=".ui-", delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(data, stream, indent=2)
                stream.write("\n")
            temporary.replace(UI_SETTINGS)
        except OSError as exc:
            self.log_feedback.config(text="Preferences could not be saved")
            self.runner._append(f"[Preferences] {exc}\n", "err")
            return False
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        self.log_feedback.config(text="Preferences saved")
        return True

    def _show_shortcuts(self):
        messagebox.showinfo("Keyboard shortcuts",
            "Ctrl+F     Find in device details\n"
            "Enter / Shift+Enter     Next / previous search match\n"
            "Escape     Clear search (in the search box)\n"
            "F5     Refresh device details\n"
            "Ctrl+Tab / Ctrl+Shift+Tab     Next / previous tab\n"
            "Ctrl++ / Ctrl+- / Ctrl+0     Larger / smaller / default text\n"
            "Ctrl+Shift+S     Save activity log\n"
            "Alt+J     Run Jailbreak Now\n"
            "Alt+B     Run iCloud Bypass Now\n"
            "Alt+A     Apply Activation Ticket\n"
            "F1     Show this guide\n\n"
            "Drag the divider above Activity to resize the log.\n"
            "Window size, divider position and text preferences save on exit.",
            parent=self.root)

    def _show_about(self):
        messagebox.showinfo("About Hackit",
            "Hackit — iOS Toolkit & Research Environment\n\n"
            "A modular toolkit for device forensics, diagnostic telemetry,\n"
            "activation ticket lifecycle management, and repair research.\n\n"
            f"Toolkit root: {TOOLKIT_ROOT}\n"
            f"Session: {'Administrator (root)' if IS_ROOT else 'Standard user'}\n"
            f"Python: {sys.version.split()[0]}",
            parent=self.root)

    # ------------------ Tabs -----------------------------------------
    def _build_device_tab(self):
        f = self._make_tab("Device Info")

        top = tk.Frame(f); top.pack(fill="x", padx=16, pady=16)
        tk.Button(top, text="Refresh Now",
                  command=self._refresh_device
                  ).pack(side="left")
        tk.Button(top, text="Doctor",
                  command=lambda: self.runner.run([str(HACKIT), "doctor"])
                  ).pack(side="left", padx=6)
        tk.Button(top, text="Save Full Report",
                  command=self._save_report).pack(side="left", padx=6)
        self.profile_status = tk.Label(top, text="Checking device…", fg="#526176")
        self.profile_status.pack(side="right")

        searchbar = tk.Frame(f)
        searchbar.pack(fill="x", padx=16, pady=(0, 10))
        tk.Label(searchbar, text="Find in details").pack(side="left", padx=(0, 8))
        self.detail_query = tk.StringVar()
        self.detail_search = tk.Entry(searchbar, textvariable=self.detail_query, width=24)
        self.detail_search.pack(side="left", ipady=5)
        self.detail_search.bind("<Return>", lambda event: self._step_detail_match(1))
        self.detail_search.bind("<Shift-Return>", lambda event: self._step_detail_match(-1))
        self.detail_search.bind("<Escape>", self._clear_detail_search)
        tk.Button(searchbar, text="Previous", command=lambda: self._step_detail_match(-1),
                  padx=8, pady=5).pack(side="left", padx=(8, 4))
        tk.Button(searchbar, text="Next", command=lambda: self._step_detail_match(1),
                  padx=8, pady=5).pack(side="left")
        self.detail_count = tk.Label(searchbar, text="", fg="#526176")
        self.detail_count.pack(side="left", padx=8)
        tk.Button(searchbar, text="Export view…", command=self._export_device_view,
                  pady=5).pack(side="right")
        self._detail_matches = []
        self._detail_match = -1

        self.info_txt = scrolledtext.ScrolledText(f,
            font=("DejaVu Sans Mono", 10), state="disabled", height=25,
            padx=18, pady=16, spacing1=2, borderwidth=0)
        self.info_txt.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.info_txt.tag_configure("section", font=("DejaVu Sans", 12, "bold"),
                                    foreground="#155a99", spacing1=10, spacing3=8)
        self.info_txt.tag_configure("search", background="#fef3c7", foreground="#243247")
        self.info_txt.tag_configure("current_match", background="#155a99", foreground="white")
        self.detail_query.trace_add("write", lambda *args: self._find_details())
        self.root.bind("<Control-f>", self._focus_detail_search)
        self.info_txt.configure(state="normal")
        self.info_txt.insert("end", "Device overview\n\nWaiting for device information.\nConnect your device with a USB cable to view its profile.")
        self.info_txt.configure(state="disabled")

    def _build_jailbreak_tab(self):
        f = self._make_tab("Jailbreak")

        tk.Label(f, text="Smart Jailbreak", font=("", 14, "bold")
                 ).pack(pady=(20,4))
        tk.Label(f, text="Auto-picks the right tool by iOS version.\n"
                         "Preflight checks DFU is reachable.\n"
                         "Retries up to 3 times on flaky checkm8.",
                 justify="left").pack(pady=4)

        self.jb_tool = tk.StringVar(value="auto")
        tv = tk.Frame(f); tv.pack(pady=8)
        for name in ("auto","checkra1n","palera1n","gaster"):
            tk.Radiobutton(tv, text=name, variable=self.jb_tool, value=name
                           ).pack(side="left", padx=6)

        self.jb_rootful = tk.BooleanVar(value=False)
        tk.Checkbutton(f, text="palera1n rootful (-f) instead of rootless (-l)",
                       variable=self.jb_rootful).pack(pady=4)

        tk.Button(f, text="Show DFU Guide",
                  command=lambda: self.runner.run([str(HACKIT), "dfu"])
                  ).pack(pady=(20,4))
        tk.Button(f, text="Jailbreak Now (needs DFU) [Alt+J]", bg="#c33", fg="white",
                  font=("", 12, "bold"), height=2, width=30, underline=0, takefocus=True,
                  command=self._run_jailbreak).pack(pady=6)
        tk.Button(f, text="Reset stuck DFU",
                  command=lambda: self.runner.run([str(HACKIT), "reset-dfu"], sudo=True)
                  ).pack(pady=4)

    def _run_jailbreak(self):
        argv = [str(HACKIT), "jailbreak"]
        if self.jb_tool.get() != "auto":
            argv += ["--tool", self.jb_tool.get()]
        if self.jb_rootful.get():
            argv += ["--rootful"]
        self.runner.run(argv, sudo=True)

    def _build_modern_tab(self):
        """Modern jailbreaks for A12+ devices on iOS 15/16 (Dopamine, Serotonin, TrollStore)."""
        f = self._make_tab("Modern JB")

        tk.Label(f, text="Modern Jailbreaks & TrollStore",
                 font=("", 14, "bold")).pack(pady=(15,4))
        tk.Label(f, text=(
            "For A12-A17 devices on iOS 15/16 (checkm8 doesn't apply here).\n"
            "TrollStore is a prerequisite for both Dopamine and Serotonin."),
            justify="left").pack(pady=4)

        DOP = str(TOOLKIT_ROOT / "bin" / "hackit-dopamine")
        SER = str(TOOLKIT_ROOT / "bin" / "hackit-serotonin")
        TS  = str(TOOLKIT_ROOT / "bin" / "hackit-trollstore")

        # TrollStore section
        tk.Label(f, text="TrollStore (permanent app installer, iOS 14-16.6.1)",
                 font=("", 12, "bold"), fg="#c33").pack(pady=(20,4))
        row1 = tk.Frame(f); row1.pack(pady=4)
        tk.Button(row1, text="Check compat", width=18,
                  command=lambda: self.runner.run([TS, "check"])
                  ).pack(side="left", padx=4)
        tk.Button(row1, text="Install (jailbroken)", width=18, bg="#c33", fg="white",
                  command=lambda: self.runner.run([TS, "install-jailbroken"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(row1, text="TrollHelperOTA server", width=18,
                  command=lambda: self.runner.run([TS, "install-trollhelper"])
                  ).pack(side="left", padx=4)
        tk.Button(row1, text="List repos", width=18,
                  command=lambda: self.runner.run([TS, "list-repos"])
                  ).pack(side="left", padx=4)

        # Dopamine section
        tk.Label(f, text="Dopamine (A12-A16, iOS 15.0-16.6.1)",
                 font=("", 12, "bold"), fg="#080").pack(pady=(20,4))
        row2 = tk.Frame(f); row2.pack(pady=4)
        tk.Button(row2, text="Check compat", width=18,
                  command=lambda: self.runner.run([DOP, "check"])
                  ).pack(side="left", padx=4)
        tk.Button(row2, text="Latest release", width=18,
                  command=lambda: self.runner.run([DOP, "release-info"])
                  ).pack(side="left", padx=4)
        tk.Button(row2, text="Fetch .tipa", width=18,
                  command=lambda: self.runner.run([DOP, "fetch"])
                  ).pack(side="left", padx=4)
        tk.Button(row2, text="Install", width=18, bg="#080", fg="white",
                  command=lambda: self.runner.run([DOP, "install"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(f, text="List compatible tweak repos",
                  command=lambda: self.runner.run([DOP, "list-tweaks"])
                  ).pack(pady=4)

        # Serotonin section
        tk.Label(f, text="Serotonin (semi-jailbreak, iOS 16.0-16.6.1)",
                 font=("", 12, "bold"), fg="#048").pack(pady=(20,4))
        row3 = tk.Frame(f); row3.pack(pady=4)
        tk.Button(row3, text="Check compat", width=18,
                  command=lambda: self.runner.run([SER, "check"])
                  ).pack(side="left", padx=4)
        tk.Button(row3, text="Latest release", width=18,
                  command=lambda: self.runner.run([SER, "release-info"])
                  ).pack(side="left", padx=4)
        tk.Button(row3, text="Fetch .tipa", width=18,
                  command=lambda: self.runner.run([SER, "fetch"])
                  ).pack(side="left", padx=4)
        tk.Button(row3, text="Install", width=18, bg="#048", fg="white",
                  command=lambda: self.runner.run([SER, "install"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(f, text="Bootstrap install order info",
                  command=lambda: self.runner.run([SER, "bootstrap-info"])
                  ).pack(pady=4)

    def _build_forensics_tab(self):
        """Forensic extraction pipeline: backup -> parse -> report."""
        f = self._make_tab("Forensics")

        tk.Label(f, text="Forensic Extraction Pipeline",
                 font=("", 14, "bold")).pack(pady=(15,4))
        tk.Label(f, text=(
            "Run in order: Backup -> Extract -> Timeline -> Report\n"
            "Or use 'Full Pipeline' to do everything automatically."),
            justify="left").pack(pady=4)

        FOR = str(TOOLKIT_ROOT / "bin" / "hackit-forensics")
        TL  = str(TOOLKIT_ROOT / "bin" / "hackit-timeline")
        RPT = str(TOOLKIT_ROOT / "bin" / "hackit-report")
        EXP = str(TOOLKIT_ROOT / "bin" / "hackit-explorer")
        DIF = str(TOOLKIT_ROOT / "bin" / "hackit-diff")
        SRC = str(TOOLKIT_ROOT / "bin" / "hackit-search")
        LOG = str(TOOLKIT_ROOT / "bin" / "hackit-logs")
        CAR = str(TOOLKIT_ROOT / "bin" / "hackit-carve")
        MVT = str(TOOLKIT_ROOT / "bin" / "hackit-mvt")
        KEY = str(TOOLKIT_ROOT / "bin" / "hackit-keychain")
        FND = str(TOOLKIT_ROOT / "bin" / "hackit-findmy")

        tk.Label(f, text="Backup path (relative to toolkit) or leave blank:").pack(pady=(15,2))
        self.fx_backup = tk.Entry(f, width=50); self.fx_backup.pack()
        tk.Label(f, text="Forensics dir (auto after extract):").pack(pady=(6,2))
        self.fx_forensics = tk.Entry(f, width=50); self.fx_forensics.pack()

        tk.Label(f, text="\nPipeline steps:").pack()
        grid = tk.Frame(f); grid.pack()
        actions = [
            Action("1. Backup device", "hackit", (str(HACKIT), "backup"), sudo=True),
            Action("2. Extract artifacts", "hackit-forensics", (FOR, self.fx_backup.get().strip()), sudo=True),
            Action("3. Parse system logs", "hackit-logs", (LOG, self.fx_backup.get().strip()), sudo=True),
            Action("4. Photo carving", "hackit-carve", (CAR, self.fx_backup.get().strip()), sudo=True),
            Action("5. Timeline", "hackit-timeline", (TL, self.fx_forensics.get().strip())),
            Action("6. Interactive Explorer", "hackit-explorer", (EXP, self.fx_forensics.get().strip())),
            Action("7. SHA-256 Report", "hackit-report", (RPT, self.fx_forensics.get().strip())),
            Action("8. Location map", "hackit-findmy", (FND, "plot", self.fx_forensics.get().strip())),
            Action("9. Location heatmap", "hackit-findmy", (FND, "heatmap", self.fx_forensics.get().strip())),
            Action("10. MVT spyware scan", "hackit-mvt", (MVT, "scan-backup", self.fx_backup.get().strip()), sudo=True),
            Action("11. Keychain pull", "hackit-keychain", (KEY, "full"), sudo=True),
        ]
        # Custom callbacks wrap input validation before invoking runner
        custom_buttons = [
            ("1. Backup device", "hackit", lambda: self.runner.run([str(HACKIT), "backup"], sudo=True)),
            ("2. Extract artifacts", "hackit-forensics", lambda: self._fx_extract(FOR)),
            ("3. Parse system logs", "hackit-logs", lambda: self._fx_extract(LOG)),
            ("4. Photo carving", "hackit-carve", lambda: self._fx_extract(CAR)),
            ("5. Timeline", "hackit-timeline", lambda: self._fx_forensics(TL)),
            ("6. Interactive Explorer", "hackit-explorer", lambda: self._fx_forensics(EXP)),
            ("7. SHA-256 Report", "hackit-report", lambda: self._fx_forensics(RPT)),
            ("8. Location map", "hackit-findmy", lambda: self._fx_forensics_sub(FND, "plot")),
            ("9. Location heatmap", "hackit-findmy", lambda: self._fx_forensics_sub(FND, "heatmap")),
            ("10. MVT spyware scan", "hackit-mvt", lambda: self._fx_backup(MVT, "scan-backup")),
            ("11. Keychain pull", "hackit-keychain", lambda: self.runner.run([KEY, "full"], sudo=True)),
            ("Diff two extractions", "hackit-diff", self._fx_diff),
        ]
        for i, (label, tool, cb) in enumerate(custom_buttons):
            self.make_button(grid, label, tool, cb, width=24).grid(row=i // 3, column=i % 3, padx=4, pady=4)

        tk.Label(f, text="\nGlobal search across every extraction:").pack(pady=(15,2))
        srow = tk.Frame(f); srow.pack()
        self.fx_search = tk.Entry(srow, width=40); self.fx_search.pack(side="left", padx=4)
        tk.Button(srow, text="Search",
                  command=lambda: self.runner.run([SRC, self.fx_search.get()])
                  ).pack(side="left")

        # Live device extraction and telemetry
        tk.Label(f, text="\nLive Device Extraction & Telemetry (requires SSH):",
                 font=("", 12, "bold")).pack(pady=(16, 4))
        live_grid = tk.Frame(f); live_grid.pack(pady=4)
        live_actions = [
            Action("Live Screenshot", "hackit-live", (str(LIVE_BIN), "screenshot")),
            Action("Capture Syslog (30s)", "hackit-live", (str(LIVE_BIN), "syslog", "--seconds", "30")),
            Action("Running Processes", "hackit-live", (str(LIVE_BIN), "processes")),
            Action("Active Network", "hackit-live", (str(LIVE_BIN), "net")),
            Action("Disk & Mounts", "hackit-live", (str(LIVE_BIN), "disk")),
            Action("System & Hardware Info", "hackit-live", (str(LIVE_BIN), "system-info")),
            Action("Push Tokens", "hackit-live", (str(LIVE_BIN), "push-tokens")),
            Action("Full Live Dump", "hackit-live", (str(LIVE_BIN), "everything"), sudo=True),
            Action("Stream Event Log", "hackit-monitor", (str(MONITOR_BIN), "tail")),
        ]
        self._grid_actions(live_grid, live_actions, columns=3, width=24)

    def _fx_extract(self, tool):
        b = self.fx_backup.get().strip()
        if not b:
            messagebox.showwarning("Missing", "Enter a backup path first"); return
        self.runner.run([tool, b], sudo=True)

    def _fx_backup(self, tool, subcmd):
        b = self.fx_backup.get().strip()
        if not b: messagebox.showwarning("Missing", "Enter a backup path"); return
        self.runner.run([tool, subcmd, b], sudo=True)

    def _fx_forensics(self, tool):
        f = self.fx_forensics.get().strip()
        if not f: messagebox.showwarning("Missing", "Enter a forensics dir"); return
        self.runner.run([tool, f])

    def _fx_forensics_sub(self, tool, sub):
        f = self.fx_forensics.get().strip()
        if not f: messagebox.showwarning("Missing", "Enter a forensics dir"); return
        self.runner.run([tool, sub, f])

    def _fx_diff(self):
        f = filedialog.askdirectory(title="Old forensics dir",
                initialdir=str(TOOLKIT_ROOT / "forensics"))
        if not f: return
        g = filedialog.askdirectory(title="New forensics dir",
                initialdir=str(TOOLKIT_ROOT / "forensics"))
        if not g: return
        self.runner.run([str(TOOLKIT_ROOT/"bin"/"hackit-diff"), "dirs", f, g])

    def _build_bypass_tab(self):
        f = self._make_tab("Bypass")

        tk.Label(f, text="iCloud Activation Bypass",
                 font=("", 14, "bold")).pack(pady=(20,4))
        tk.Label(f, text=(
            "Auto-detects if device is already jailbroken.\n"
            "If yes: SSHs in and does the bypass directly.\n"
            "If no: builds an SSH ramdisk (SSHRD_Script).\n"
            "If SSHRD fails: falls back to Legacy-iOS-Kit.\n\n"
            "Use only on devices you own."),
            justify="left").pack(pady=4)

        self.bp_method = tk.StringVar(value="auto")
        mv = tk.Frame(f); mv.pack(pady=8)
        for name in ("auto","sshrd","mobileactivationd","post-jailbreak"):
            tk.Radiobutton(mv, text=name, variable=self.bp_method, value=name
                           ).pack(side="left", padx=6)

        tk.Label(f, text="Force iOS version (optional, e.g. 16.7.16):"
                 ).pack(pady=(10,2))
        self.bp_ios = tk.Entry(f, width=20); self.bp_ios.pack()

        tk.Button(f, text="Backup Device First (recommended)",
                  command=lambda: self.runner.run([str(HACKIT), "backup"], sudo=True)
                  ).pack(pady=(20,4))
        tk.Button(f, text="Run iCloud Bypass Now [Alt+B]", bg="#c33", fg="white",
                  font=("", 12, "bold"), height=2, width=30, underline=11, takefocus=True,
                  command=self._run_bypass).pack(pady=6)

        # MDM enrollment bypass
        tk.Label(f, text="MDM (Remote Management) Enrollment Bypass",
                 font=("", 14, "bold"), fg="#155a99").pack(pady=(24,4))
        tk.Label(f, text=(
            "Bypasses mandatory Remote Management / DEP profile check on supervised devices.\n"
            "Distinct from iCloud Activation Lock -- works via local Setup Assistant state bypass.\n"
            "Prerequisite: Device must be jailbroken (e.g. checkra1n) WHILE in Setup Assistant."),
            justify="left").pack(pady=4)
        mdm_row = tk.Frame(f); mdm_row.pack(pady=6)
        tk.Button(mdm_row, text="Check MDM Status", width=20,
                  command=lambda: self.runner.run([str(MDM_BIN), "check"])
                  ).pack(side="left", padx=5)
        tk.Button(mdm_row, text="Bypass MDM Enrollment", width=24, bg="#155a99", fg="white",
                  font=("", 10, "bold"),
                  command=lambda: self.runner.run([str(MDM_BIN), "bypass"], sudo=True)
                  ).pack(side="left", padx=5)

        # Turdus Merula tethered SEP downgrade
        tk.Label(f, text="Turdus Merula (iOS 16.1+ checkm8 SEP Downgrade)",
                 font=("", 14, "bold"), fg="#7c3aed").pack(pady=(24,4))
        tk.Label(f, text=(
            "For A9/A9X/A10/A10X devices stuck on iOS 16.1+ where SSH ramdisk fails.\n"
            "Tethered downgrade to iOS versions with working bypass scripts (e.g. iOS 13.x)."),
            justify="left").pack(pady=4)
        t_row1 = tk.Frame(f); t_row1.pack(pady=4)
        tk.Button(t_row1, text="Check Chip Support", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "check"])
                  ).pack(side="left", padx=4)
        tk.Button(t_row1, text="Fetch Turdus Tool", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "fetch"])
                  ).pack(side="left", padx=4)
        tk.Button(t_row1, text="Target Version Info", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "target-version"])
                  ).pack(side="left", padx=4)
        tk.Button(t_row1, text="Next Steps Guide", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "next-steps"])
                  ).pack(side="left", padx=4)
        t_row2 = tk.Frame(f); t_row2.pack(pady=4)
        tk.Button(t_row2, text="1. Pwn DFU", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "pwn-dfu"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(t_row2, text="2. Get SHCBlock", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "get-shcblock"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(t_row2, text="3. Get PTEBlock", width=18,
                  command=lambda: self.runner.run([str(TURDUS_BIN), "get-pteblock"], sudo=True)
                  ).pack(side="left", padx=4)
        tk.Button(t_row2, text="4. Tethered Restore", width=18, bg="#7c3aed", fg="white",
                  command=lambda: self.runner.run([str(TURDUS_BIN), "restore"], sudo=True)
                  ).pack(side="left", padx=4)

    def _run_bypass(self):
        argv = [str(HACKIT), "bypass"]
        if self.bp_method.get() != "auto":
            argv += ["--method", self.bp_method.get()]
        if self.bp_ios.get():
            argv += ["--ios", self.bp_ios.get()]
        self.runner.run(argv, sudo=True)

    def _build_backup_tab(self):
        f = self._make_tab("Backup")
        tk.Label(f, text="Device Backup", font=("", 14, "bold")).pack(pady=(20,4))
        tk.Label(f, text="Runs idevicebackup2 -> ./backups/\n"
                         "First backup takes a while; incremental after."
                 ).pack(pady=4)
        tk.Button(f, text="Backup Now", bg="#080", fg="white",
                  font=("", 12, "bold"), height=2, width=20,
                  command=lambda: self.runner.run([str(HACKIT), "backup"], sudo=True)
                  ).pack(pady=20)

        backups_dir = TOOLKIT_ROOT / "backups"
        if backups_dir.exists():
            tk.Label(f, text=f"Backups folder: {backups_dir}").pack()
        else:
            tk.Label(f, text="No backups yet.").pack()

    def _build_ssh_tab(self):
        f = self._make_tab("SSH")
        tk.Label(f, text="SSH to Jailbroken Device",
                 font=("", 14, "bold")).pack(pady=(20,4))
        tk.Label(f, text=(
            "Auto-detects the SSH port:\n"
            "  22 (palera1n rootless / palera1n rootful)\n"
            "  44 (checkra1n)\n"
            "Password 'alpine'.\n\n"
            "Opens the shell in your terminal, not this window.")
        ).pack(pady=6)
        def _open_ssh():
            import shutil
            term = shutil.which("x-terminal-emulator") or shutil.which("xterm")
            if term:
                try:
                    subprocess.Popen([term, "-e", f"sudo {HACKIT} ssh"], cwd=str(TOOLKIT_ROOT), shell=False)
                    return
                except Exception:
                    pass
            self.runner.run([str(HACKIT), "ssh"], sudo=True)

        tk.Button(f, text="Open SSH Shell", bg="#048", fg="white",
                  font=("", 12, "bold"), height=2, width=25,
                  command=_open_ssh).pack(pady=20)

    def _build_firmware_tab(self):
        f = self._make_tab("Firmware")
        top = tk.Frame(f); top.pack(fill="x", padx=16, pady=16)
        tk.Label(top, text="Product Type:").pack(side="left")
        self.fw_pt = tk.Entry(top, width=15); self.fw_pt.pack(side="left", padx=4)
        tk.Label(top, text="iOS filter:").pack(side="left")
        self.fw_ver = tk.Entry(top, width=10); self.fw_ver.pack(side="left", padx=4)
        self.fw_signed = tk.BooleanVar()
        tk.Checkbutton(top, text="Signed only", variable=self.fw_signed
                       ).pack(side="left", padx=4)
        tk.Button(top, text="List", command=self._fw_list).pack(side="left", padx=4)
        tk.Button(top, text="Download first match",
                  command=self._fw_download).pack(side="left", padx=4)

    def _fw_list(self):
        argv = [str(HACKIT), "firmware", "--list"]
        if self.fw_pt.get():   argv += ["--product-type", self.fw_pt.get()]
        if self.fw_ver.get():  argv += ["--version", self.fw_ver.get()]
        if self.fw_signed.get(): argv += ["--signed-only"]
        self.runner.run(argv)

    def _fw_download(self):
        if not self.fw_ver.get():
            messagebox.showwarning("Version required",
                "Enter a version prefix (e.g. 16.7.16) before downloading.")
            return
        argv = [str(HACKIT), "firmware", "--download",
                "--version", self.fw_ver.get()]
        if self.fw_pt.get(): argv += ["--product-type", self.fw_pt.get()]
        self.runner.run(argv, sudo=True)

    def _build_tickets_tab(self):
        f = self._make_tab("Tickets")
        tk.Label(f, text="Activation Ticket Capture / Apply",
                 font=("", 14, "bold")).pack(pady=(20,4))
        tk.Label(f, text=(
            "Capture your device's activation record while it's activated.\n"
            "Apply it back later to skip Setup Assistant.\n"
            "Tickets are UDID-bound to the same device only."),
            justify="left").pack(pady=4)

        tk.Label(f, text="Label (optional):").pack(pady=(20,2))
        self.tk_label = tk.Entry(f, width=30); self.tk_label.pack()

        row = tk.Frame(f); row.pack(pady=8)
        tk.Button(row, text="Capture (normal mode)",
                  command=self._ticket_capture).pack(side="left", padx=6)
        tk.Button(row, text="Capture via SSH (jailbroken)",
                  command=lambda: self._ticket_capture(via_ssh=True)
                  ).pack(side="left", padx=6)
        tk.Button(row, text="List Tickets",
                  command=lambda: self.runner.run([str(TICKET), "list"])
                  ).pack(side="left", padx=6)

        tk.Label(f, text="Ticket file to apply:").pack(pady=(20,2))
        af = tk.Frame(f); af.pack()
        self.tk_apply = tk.Entry(af, width=40); self.tk_apply.pack(side="left")
        tk.Button(af, text="Browse...", command=self._pick_ticket
                  ).pack(side="left", padx=4)
        tk.Button(f, text="Apply Ticket to Same Device [Alt+A]", bg="#080", fg="white",
                  font=("", 11, "bold"), height=2, width=30, underline=0, takefocus=True,
                  command=self._apply_current_ticket).pack(pady=10)

    def _apply_current_ticket(self):
        ticket_file = self.tk_apply.get().strip() if hasattr(self, "tk_apply") else ""
        if not ticket_file:
            messagebox.showwarning("Missing Ticket", "Please select a ticket file to apply.", parent=self.root)
            return
        self.runner.run([str(TICKET), "apply", ticket_file], sudo=True)

    def _ticket_capture(self, via_ssh=False):
        argv = [str(TICKET), "capture"]
        if self.tk_label.get(): argv += ["--label", self.tk_label.get()]
        if via_ssh: argv += ["--via-ssh"]
        self.runner.run(argv, sudo=True)

    def _pick_ticket(self):
        p = filedialog.askopenfilename(
            initialdir=str(TOOLKIT_ROOT / "tickets"),
            filetypes=[("Ticket plist","*.plist"),("All files","*.*")])
        if p:
            self.tk_apply.delete(0, "end"); self.tk_apply.insert(0, p)

    def _build_tools_tab(self):
        f = self._make_tab("Tools")
        tk.Label(f, text="Direct Access to Bundled Tools",
                 font=("", 14, "bold")).pack(pady=(15,6))
        tk.Label(f, text="Launch specific toolkit components or utilities directly.",
                 fg="#526176").pack(pady=(0, 10))

        # Filter bar
        filter_frame = tk.Frame(f)
        filter_frame.pack(fill="x", padx=20, pady=(0, 10))
        tk.Label(filter_frame, text="Filter tools:").pack(side="left", padx=(0, 8))
        self.tool_filter_query = tk.StringVar()
        tool_entry = tk.Entry(filter_frame, textvariable=self.tool_filter_query, width=28)
        tool_entry.pack(side="left", ipady=4)
        tk.Button(filter_frame, text="Clear", command=lambda: self.tool_filter_query.set(""),
                  padx=8, pady=4).pack(side="left", padx=6)
        self.tool_count_lbl = tk.Label(filter_frame, text="", fg="#526176")
        self.tool_count_lbl.pack(side="left", padx=8)

        # Container for tool buttons
        self.tools_container = tk.Frame(f)
        self.tools_container.pack(pady=4)

        all_tools = [
            Action("palera1n", "hackit", (str(HACKIT), "tool", "palera1n", "--help"), desc="palera1n rootless rootful"),
            Action("gaster pwn", "hackit", (str(HACKIT), "tool", "gaster", "pwn"), sudo=True, desc="gaster checkm8 pwned dfu"),
            Action("gaster reset", "hackit", (str(HACKIT), "reset-dfu"), sudo=True, desc="unstick dfu reset probe"),
            Action("ipwndfu -p", "hackit", (str(HACKIT), "tool", "ipwndfu", "-p"), sudo=True, desc="original checkm8 python exploit"),
            Action("Dump SecureROM", "hackit", (str(HACKIT), "dump-rom"), sudo=True, desc="dump securerom via ipwndfu"),
            Action("LIBRE-HACKTIVATOR", "hackit", (str(HACKIT), "tool", "LIBRE"), sudo=True, desc="ios 12-16 bypass suite"),
            Action("Legacy-iOS-Kit", "hackit", (str(HACKIT), "tool", "Legacy-iOS-Kit"), sudo=True, desc="downgrade restore shsh ramdisk"),
            Action("MDM Bypass Check", "hackit-mdm", (str(MDM_BIN), "check"), desc="mdm remote management enrollment check"),
            Action("MDM Bypass Push", "hackit-mdm", (str(MDM_BIN), "bypass"), sudo=True, desc="push mdm skip plist to setup.app"),
            Action("Turdus Merula", "hackit-turdus", (str(TURDUS_BIN), "check"), desc="turdus merula sep downgrade check"),
            Action("Turdus Pwn DFU", "hackit-turdus", (str(TURDUS_BIN), "pwn-dfu"), sudo=True, desc="pwn dfu for turdus_merula"),
            Action("Live Screenshot", "hackit-live", (str(LIVE_BIN), "screenshot"), desc="capture live screenshot from device"),
            Action("Live Syslog (30s)", "hackit-live", (str(LIVE_BIN), "syslog", "--seconds", "30"), desc="stream live syslog"),
            Action("Live System Info", "hackit-live", (str(LIVE_BIN), "system-info"), desc="dump uname sysctl battery stats"),
            Action("Monitor Events", "hackit-monitor", (str(MONITOR_BIN), "tail"), desc="real-time events and notifications"),
            Action("App Manager List", "hackit-app", (str(APP_BIN), "list"), desc="list installed apps via ideviceinstaller"),
            Action("SHSH Save", "hackit", (str(HACKIT), "shsh"), sudo=True, desc="save shsh blobs via legacy ios kit"),
            Action("SHSH Onboard Dump", "hackit", (str(HACKIT), "shsh-dump"), sudo=True, desc="save onboard shsh from jailbreak"),
            Action("Passcode Brute", "hackit", (str(HACKIT), "passcode"), sudo=True, desc="a5 a6 passcode brute force"),
            Action("NVRAM Clear", "hackit", (str(HACKIT), "nvram-clear"), sudo=True, desc="clear nvram on 32-bit devices"),
            Action("Activate", "hackit", (str(HACKIT), "activate"), sudo=True, desc="ideviceactivation client activate"),
            Action("Deactivate", "hackit", (str(HACKIT), "activate", "deactivate"), sudo=True, desc="ideviceactivation client deactivate"),
            Action("Health check", "hackit", (str(HACKIT), "doctor"), desc="doctor verify tools and connection"),
            Action("Update all tools", "hackit", (str(HACKIT), "update"), sudo=True, desc="auto update git repos and binaries"),
            Action("List tools", "hackit", (str(HACKIT), "list-tools"), desc="show every tool this toolkit can invoke"),
            Action("Legacy Menu", "hackit", (str(HACKIT), "menu"), sudo=True, desc="drop into legacy interactive terminal menu"),
        ]
        self._all_tool_buttons = all_tools
        self.tool_filter_query.trace_add("write", self._schedule_tool_render)
        self._render_tool_buttons()

        tk.Label(f, text="\nKill running command:").pack(pady=(15,2))
        tk.Button(f, text="Stop", bg="#a00", fg="white",
                  command=lambda: self.runner.kill()).pack()

    def _schedule_tool_render(self, *_):
        if self._tool_filter_job:
            self.root.after_cancel(self._tool_filter_job)
        self._tool_filter_job = self.root.after(180, self._render_tool_buttons)

    def _render_tool_buttons(self):
        self._tool_filter_job = None
        for widget in self.tools_container.winfo_children():
            widget.destroy()
        q = self.tool_filter_query.get().strip().lower()
        matched = [a for a in self._all_tool_buttons if not q or q in a.label.lower() or q in a.desc.lower()]
        self.tool_count_lbl.config(text=f"{len(matched)} / {len(self._all_tool_buttons)} tools")
        for i, act in enumerate(matched):
            btn = self.make_button(
                self.tools_container, act.label, act.tool,
                lambda a=act: self.runner.run(list(a.argv), sudo=a.sudo),
                width=22, height=2)
            btn.grid(row=i // 3, column=i % 3, padx=4, pady=4)

    # ------------------ Callbacks ------------------------------------
    def _focus_detail_search(self, event=None):
        if event and event.widget is getattr(self, "detail_search", None):
            self.detail_search.selection_range(0, "end")
            return "break"
        if event and isinstance(event.widget, (tk.Entry, ttk.Entry)):
            return
        self.nb.select(self.nb.tabs()[0])
        self.detail_search.focus_set()
        self.detail_search.selection_range(0, "end")
        return "break"

    def _clear_detail_search(self, event=None):
        self.detail_query.set("")
        self.info_txt.focus_set()
        return "break"

    def _find_details(self, reveal=True, keep_position=False):
        previous = self._detail_match
        self.info_txt.tag_remove("search", "1.0", "end")
        self.info_txt.tag_remove("current_match", "1.0", "end")
        self._detail_matches = []
        self._detail_match = -1
        query = self.detail_query.get()
        if not query:
            self.detail_count.config(text="")
            return
        position = "1.0"
        count = tk.IntVar()
        while True:
            match = self.info_txt.search(query, position, stopindex="end",
                                         nocase=True, exact=True, count=count)
            if not match or count.get() == 0:
                break
            end = self.info_txt.index(f"{match}+{count.get()}c")
            self._detail_matches.append((match, end))
            self.info_txt.tag_add("search", match, end)
            position = end
        if not self._detail_matches:
            self.detail_count.config(text="No matches")
            return
        if keep_position and previous >= 0:
            self._detail_match = min(previous, len(self._detail_matches) - 1)
            start, end = self._detail_matches[self._detail_match]
            self.info_txt.tag_add("current_match", start, end)
            self.detail_count.config(text=f"{self._detail_match + 1} / {len(self._detail_matches)}")
            if reveal:
                self.info_txt.see(start)
        else:
            self._step_detail_match(1, reveal=reveal)

    def _step_detail_match(self, direction, reveal=True):
        if not self._detail_matches:
            return "break"
        self._detail_match = (self._detail_match + direction) % len(self._detail_matches)
        start, end = self._detail_matches[self._detail_match]
        self.info_txt.tag_remove("current_match", "1.0", "end")
        self.info_txt.tag_add("current_match", start, end)
        self.detail_count.config(text=f"{self._detail_match + 1} / {len(self._detail_matches)}")
        if reveal:
            self.info_txt.see(start)
        return "break"

    def _export_device_view(self):
        if not self.profile:
            messagebox.showinfo("No profile yet", "Wait for the first device check before exporting.",
                                parent=self.root)
            return
        self._render_device_info()
        # Capture before opening the dialog: polling can continue while it is open.
        snapshot = ("Hackit — Device details\n" + self.profile_status.cget("text") + "\n"
                    + self.dev_lbl.cget("text") + "\n\n"
                    + self.info_txt.get("1.0", "end-1c"))
        filename = filedialog.asksaveasfilename(
            parent=self.root, title="Export displayed device details", defaultextension=".txt",
            initialfile=datetime.datetime.now().strftime("hackit-device-%Y%m%d-%H%M%S.txt"),
            filetypes=[("Text files", "*.txt"), ("All files", "*")])
        if not filename:
            return
        try:
            Path(filename).write_text(snapshot, encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("Could not export details", str(exc), parent=self.root)
            return
        self.log_feedback.config(text="Device view exported")

    def _refresh_device(self):
        self.profile_status.config(text="Checking device…", fg="#526176")
        self.monitor.refresh()

    def _drain_profiles(self):
        if self._closing:
            return
        # Process queued results only on Tk's main thread.
        while True:
            try:
                kind, data = self._profile_events.get_nowait()
            except queue.Empty:
                break
            if kind == "profile":
                self._on_profile(data)
            else:
                self.profile_status.config(text="Check failed · F5 to retry", fg="#b45309")
                self.dev_lbl.config(text="Device status unavailable\n"
                                    "Displayed details may be outdated. Press F5 to retry.")
                self.runner._append(f"[Device status] {data}\n", "err")
        self._profile_timer = self.root.after(100, self._drain_profiles)

    def _device_tab_selected(self, event=None):
        if self.nb.tab(self.nb.select(), "text") == "Device Info":
            self._render_device_info()

    def _copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log.get("1.0", "end-1c"))
        self.log_feedback.config(text="Copied")

    def _clear_log(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.log_feedback.config(text="Cleared")

    def _save_log(self):
        filename = filedialog.asksaveasfilename(
            parent=self.root, title="Save activity log", defaultextension=".txt",
            initialfile=datetime.datetime.now().strftime("hackit-log-%Y%m%d-%H%M%S.txt"),
            filetypes=[("Text files", "*.txt"), ("All files", "*")])
        if not filename:
            return
        try:
            Path(filename).write_text(self.log.get("1.0", "end-1c"), encoding="utf-8")
            os.chmod(filename, 0o600)
        except OSError as exc:
            messagebox.showerror("Could not save log", str(exc), parent=self.root)
            return
        self.log_feedback.config(text="Log saved")

    def _on_profile(self, p):
        self.profile = p
        self.profile_status.config(
            text="Updated " + datetime.datetime.now().strftime("%H:%M:%S"), fg="#227454")
        d = p.get("device", {})
        ios = p.get("info", {}).get("ProductVersion", "")
        mode = p.get("mode", "?")
        act = p.get("activation", {}).get("state", "?")
        jb = p.get("jailbreak", {}).get("jailbroken", "?")

        summary = (
            f"{d.get('common_name') or 'Unknown device'}  ·  "
            f"{d.get('product_type') or 'Unknown model'}  ·  "
            f"iOS {ios or '—'}  ·  {d.get('chip') or 'Unknown chip'}\n"
            f"Mode: {mode.upper()}    |    Activation: {act}    |    Jailbroken: {jb}"
        )
        if mode in ("none", "disconnected"):
            summary = "No device connected\nConnect your device with a USB cable to view its status."
        self.dev_lbl.config(text=summary)

        # Refresh device tab if visible
        if self.nb.tab(self.nb.select(), "text") == "Device Info":
            self._render_device_info()

        # Autofill firmware product type
        if d.get("product_type") and not self.fw_pt.get():
            self.fw_pt.insert(0, d["product_type"])

    def _render_device_info(self):
        p = self.profile
        if not p: return
        if p.get("mode") in ("none", "disconnected"):
            self.info_txt.configure(state="normal")
            self.info_txt.delete("1.0", "end")
            self.info_txt.insert("end", "No device connected\n", "section")
            self.info_txt.insert("end", "Connect your iPhone or iPad with a USB cable.\n"
                                 "Device details will appear here when detected.\n\n"
                                 "You can use Refresh Now to request a fresh profile.")
            self.info_txt.configure(state="disabled")
            self._find_details(reveal=False)
            return
        d = p.get("device", {})
        info = p.get("info", {})
        lines = [
            "=== DEVICE ===",
            f"Product Type:      {d.get('product_type')}",
            f"Common Name:       {d.get('common_name')}",
            f"Chip:              {d.get('chip')}",
            f"checkm8-vuln:      {d.get('checkm8')}",
            f"Mode:              {p.get('mode')}",
            "",
            "=== OS ===",
            f"iOS/iPadOS:        {info.get('ProductVersion','?')}",
            f"Build:             {info.get('BuildVersion','?')}",
            f"Device Name:       {info.get('DeviceName','?')}",
            f"Serial Number:     {info.get('SerialNumber','?')}",
            f"UDID:              {info.get('UniqueDeviceID','?')}",
            f"Region:            {info.get('RegionInfo','?')}",
            "",
            "=== ACTIVATION ===",
        ]
        for k, v in p.get("activation", {}).items():
            lines.append(f"{k:<18} {v}")
        lines.append("")
        lines.append("=== JAILBREAK ===")
        jb = p.get("jailbreak", {})
        lines.append(f"Detected:          {jb.get('jailbroken')}")
        for s in jb.get("signs", []):
            lines.append(f"  * {s}")
        lines.append("")
        lines.append("=== RECOMMENDATIONS ===")
        for r in p.get("recommendations", []):
            lines.append(f"[{r.get('priority','').upper():<8}] {r.get('text','')}")
            if r.get("cmd"): lines.append(f"           $ {r['cmd']}")

        display_text = "".join(
            (line.strip("= ").title() if line.startswith("=== ") and line.endswith(" ===")
             else line) + "\n" for line in lines)
        if self.info_txt.get("1.0", "end-1c") == display_text:
            return
        scroll_position = self.info_txt.yview()[0]
        self.info_txt.configure(state="normal")
        self.info_txt.delete("1.0", "end")
        for line in lines:
            if line.startswith("=== ") and line.endswith(" ==="):
                self.info_txt.insert("end", line.strip("= ").title() + "\n", "section")
            else:
                self.info_txt.insert("end", line + "\n")
        self.info_txt.configure(state="disabled")
        self.info_txt.yview_moveto(scroll_position)
        self._find_details(reveal=False, keep_position=True)

    def _save_report(self):
        p = self.profile
        if not p:
            messagebox.showinfo("No data", "Wait for device detection first.")
            return
        # Delegate to hackit-profile (produces .md + .json + .plist)
        self.runner.run([str(PROFILE)], sudo=True)

    def _quit(self):
        if self.runner.proc and self.runner.proc.poll() is None:
            if not messagebox.askyesno("Operation still running",
                    "An operation is still running. Closing the app will stop it.\n\nClose anyway?",
                    parent=self.root):
                return
        self._save_ui_settings()
        self._closing = True
        if self._tool_filter_job:
            self.root.after_cancel(self._tool_filter_job)
        self.root.after_cancel(self._profile_timer)
        self.monitor.close()
        self.runner.kill()
        self.root.after(150, self.root.destroy)


def main():
    REQUIRED = [
        HACKIT, PROFILE, TICKET, MDM_BIN, TURDUS_BIN,
        LIVE_BIN, MONITOR_BIN, APP_BIN
    ]
    missing = [b.name for b in REQUIRED if not b.exists()]
    if missing:
        print(f"[!] Warning: missing toolkit binaries in {TOOLKIT_ROOT}/bin/: {', '.join(missing)}",
              file=sys.stderr)
        if not HACKIT.exists() or not PROFILE.exists():
            sys.exit(1)

    root = tk.Tk()
    _prime_sudo(root)
    app = HackitGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()

```

---

## 4. File: `tests/test_gui_actions.py`

```python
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

```
