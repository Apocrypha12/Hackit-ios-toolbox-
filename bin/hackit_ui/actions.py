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
