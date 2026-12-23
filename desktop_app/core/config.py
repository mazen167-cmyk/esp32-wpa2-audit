"""Settings persistence and toolchain auto-detection for ESP32 WPA2 Security Audit."""

from __future__ import annotations

import glob
import json
import os
import shutil
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class AuditSettings:
    arduino_cli_path: str = ""
    hashcat_path: str = ""
    wordlist_path: str = ""
    out_dir: str = ""
    esp32_fqbn: str = "esp32:esp32:esp32"
    baud_rate: int = 115200
    capture_timeout: int = 120
    last_com_port: str = ""
    last_ssid: str = ""
    last_mask: str = "?d?d?d?d?d?d?d?d"
    esp32_rate_hps: float = 18.0
    gpu_rate_hps: float = 140000.0


def repo_root_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def _settings_file_path() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        base = Path(appdata) / "ESP32_WPA2_Audit"
    else:
        base = Path.home() / ".esp32_wpa2_audit"
    base.mkdir(parents=True, exist_ok=True)
    return base / "settings.json"


def detect_arduino_cli() -> str:
    found = shutil.which("arduino-cli")
    if found:
        return found

    local_appdata = os.environ.get("LOCALAPPDATA", "")
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    candidates = [
        os.path.join(
            program_files,
            "Arduino IDE",
            "resources",
            "app",
            "lib",
            "backend",
            "resources",
            "arduino-cli.exe",
        ),
    ]
    if local_appdata:
        candidates.extend([
            os.path.join(
                local_appdata,
                "Programs",
                "Arduino IDE",
                "resources",
                "app",
                "lib",
                "backend",
                "resources",
                "arduino-cli.exe",
            ),
            os.path.join(local_appdata, "Programs", "arduino-cli", "arduino-cli.exe"),
        ])
    for p in candidates:
        if os.path.isfile(p):
            return p
    return ""


def detect_hashcat() -> str:
    found = shutil.which("hashcat") or shutil.which("hashcat.exe")
    if found:
        return found

    root = repo_root_dir()
    patterns = [
        str(root / "tools" / "hashcat*" / "hashcat.exe"),
        str(root / "hashcat*" / "hashcat.exe"),
        r"C:\hashcat*\hashcat.exe",
        r"C:\Tools\hashcat*\hashcat.exe",
        os.path.join(os.environ.get("USERPROFILE", ""), "Downloads", "hashcat*", "hashcat.exe"),
    ]
    for pat in patterns:
        matches = sorted(glob.glob(pat), reverse=True)
        for m in matches:
            if os.path.isfile(m):
                return m
    return ""


def detect_wordlist() -> str:
    root = repo_root_dir()
    candidates = [
        root / "wordlists" / "rockyou.txt",
        root / "wordlists" / "rockyou.txt.gz",
        root / "rockyou.txt",
        root / "rockyou.txt.gz",
        Path(os.environ.get("USERPROFILE", "")) / "Downloads" / "rockyou.txt",
        Path(os.environ.get("USERPROFILE", "")) / "Downloads" / "rockyou.txt.gz",
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    for pat in ("*.txt", "*.txt.gz", "*.gz"):
        matches = glob.glob(str(root / "wordlists" / pat))
        if matches:
            return matches[0]
    return ""


def load_settings() -> AuditSettings:
    settings = AuditSettings()
    path = _settings_file_path()
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            for field_name in (
                "arduino_cli_path",
                "hashcat_path",
                "wordlist_path",
                "out_dir",
                "esp32_fqbn",
                "last_com_port",
                "last_ssid",
                "last_mask",
            ):
                if field_name in raw:
                    setattr(settings, field_name, str(raw[field_name]))
            if "baud_rate" in raw:
                settings.baud_rate = int(raw["baud_rate"])
            if "capture_timeout" in raw:
                settings.capture_timeout = int(raw["capture_timeout"])
            if "esp32_rate_hps" in raw:
                settings.esp32_rate_hps = float(raw["esp32_rate_hps"])
            if "gpu_rate_hps" in raw:
                settings.gpu_rate_hps = float(raw["gpu_rate_hps"])
        except (OSError, ValueError, TypeError):
            pass

    if not settings.arduino_cli_path or not os.path.isfile(settings.arduino_cli_path):
        settings.arduino_cli_path = detect_arduino_cli()
    if not settings.hashcat_path or not os.path.isfile(settings.hashcat_path):
        settings.hashcat_path = detect_hashcat()
    if not settings.wordlist_path or not os.path.isfile(settings.wordlist_path):
        settings.wordlist_path = detect_wordlist()
    if not settings.out_dir:
        settings.out_dir = str(repo_root_dir() / "captures")

    return settings


def save_settings(settings: AuditSettings) -> None:
    path = _settings_file_path()
    path.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")
