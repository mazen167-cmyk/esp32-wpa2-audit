"""Native Windows desktop UI for the ESP32 WPA2 Security Audit suite."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk

from core.audit_engine import (
    ESP32_BOARDS,
    AuditPipelineRunner,
    AuditVerdict,
    FirmwareFlasher,
    PortInfo,
    ScannedNetwork,
    SerialReaderTask,
    list_serial_ports,
    prepare_benchmark_sketch,
    prepare_capture_sketch,
    resolve_report_pdf,
)
from core.config import (
    AuditSettings,
    detect_arduino_cli,
    detect_hashcat,
    detect_wordlist,
    load_settings,
    save_settings,
)
from core.math_utils import (
    CHARSET_PRESETS,
    compute_mask_keyspace,
    format_big_number,
    format_duration,
    rate_security,
)
from core.wpa_parser import HandshakeAnalysis, analyze_frames, parse_hex_lines, read_frames_file

# Dark Slate Engineering Theme
BG_APP = "#0B1120"
BG_SIDEBAR = "#0F172A"
BG_CARD = "#111C30"
BG_INPUT = "#0A101D"
BORDER_COLOR = "#24324A"
ACCENT_BLUE = "#0284C7"
ACCENT_BLUE_HOVER = "#0369A1"
ACCENT_CYAN = "#38BDF8"
ACCENT_GREEN = "#10B981"
ACCENT_GREEN_HOVER = "#059669"
ACCENT_AMBER = "#F59E0B"
ACCENT_RED = "#EF4444"
ACCENT_RED_HOVER = "#DC2626"
ACCENT_PURPLE = "#8B5CF6"
TEXT_PRIMARY = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"
TEXT_MUTED = "#64748B"

MONO_FONT = ("Consolas", 12)
MONO_SMALL = ("Consolas", 11)
UI_FONT = ("Segoe UI", 13)
UI_BOLD = ("Segoe UI", 13, "bold")
TITLE_FONT = ("Segoe UI", 18, "bold")
SECTION_FONT = ("Segoe UI", 14, "bold")


class WPA2AuditDesktopApp(ctk.CTk):
    """Main desktop window for ESP32 WPA2 Security Audit."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("ESP32 WPA2 Security Audit")
        self.geometry("1280x840")
        self.minsize(1060, 700)
        self.configure(fg_color=BG_APP)

        self.settings: AuditSettings = load_settings()
        self.pipeline = AuditPipelineRunner()
        self.flasher = FirmwareFlasher()
        self.serial_reader = SerialReaderTask()
        self._ui_queue: queue.Queue[tuple] = queue.Queue()

        self._ports: list[PortInfo] = []
        self._scanned_networks: dict[str, ScannedNetwork] = {}
        self._last_analysis: Optional[HandshakeAnalysis] = None
        self._last_hc22000_line: str = ""

        self._build_layout()
        self._refresh_all_ports()
        self._update_status_badges()
        self._update_mask_estimate()
        self._update_math_calculator()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(40, self._poll_ui_queue)

    # ------------------------------------------------------------------
    # Sidebar & Main Layout
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = ctk.CTkFrame(
            self, width=236, corner_radius=0, fg_color=BG_SIDEBAR, border_width=0
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self.sidebar.grid_rowconfigure(7, weight=1)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, padx=16, pady=(20, 14), sticky="ew")

        ctk.CTkLabel(
            brand,
            text="ESP32 WPA2 Audit",
            font=("Segoe UI", 16, "bold"),
            text_color=ACCENT_CYAN,
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            brand,
            text="Security Research Suite",
            font=("Segoe UI", 12),
            text_color=TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        badge_row = ctk.CTkFrame(brand, fg_color="transparent")
        badge_row.pack(fill="x", pady=(10, 0))
        ctk.CTkLabel(
            badge_row,
            text=" Passive Capture Only ",
            font=("Segoe UI", 10, "bold"),
            fg_color="#1E3A5F",
            text_color="#7DD3FC",
            corner_radius=6,
            height=22,
        ).pack(side="left")

        ctk.CTkFrame(self.sidebar, height=1, fg_color=BORDER_COLOR).grid(
            row=1, column=0, sticky="ew", padx=16, pady=(4, 12)
        )

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("audit", "Audit Pipeline"),
            ("firmware", "ESP32 Firmware"),
            ("converter", "Converter (.hc22000)"),
            ("benchmark", "Benchmark & Math"),
            ("settings", "Settings"),
        ]
        for idx, (key, label) in enumerate(nav_items, start=2):
            btn = ctk.CTkButton(
                self.sidebar,
                text=label,
                height=40,
                corner_radius=8,
                anchor="w",
                font=UI_BOLD,
                fg_color="transparent",
                text_color=TEXT_SECONDARY,
                hover_color="#1E293B",
                command=lambda k=key: self._show_page(k),
            )
            btn.grid(row=idx, column=0, padx=12, pady=4, sticky="ew")
            self._nav_buttons[key] = btn

        # Bottom System Status card + Open REPORT.pdf button
        bottom_box = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        bottom_box.grid(row=8, column=0, padx=12, pady=(8, 16), sticky="sew")

        if resolve_report_pdf():
            ctk.CTkButton(
                bottom_box,
                text="Open Technical Report (PDF)",
                height=32,
                fg_color="#1E293B",
                hover_color="#334155",
                font=("Segoe UI", 12, "bold"),
                command=self._on_open_report,
            ).pack(fill="x", pady=(0, 10))

        status_card = ctk.CTkFrame(
            bottom_box,
            fg_color=BG_CARD,
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=10,
        )
        status_card.pack(fill="x")

        ctk.CTkLabel(
            status_card,
            text="TOOLCHAINS",
            font=("Segoe UI", 10, "bold"),
            text_color=TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 6))

        self.lbl_st_cli = ctk.CTkLabel(status_card, text="arduino-cli: ...", font=("Segoe UI", 11), anchor="w")
        self.lbl_st_cli.pack(fill="x", padx=12, pady=2)

        self.lbl_st_hc = ctk.CTkLabel(status_card, text="hashcat: ...", font=("Segoe UI", 11), anchor="w")
        self.lbl_st_hc.pack(fill="x", padx=12, pady=2)

        self.lbl_st_wl = ctk.CTkLabel(status_card, text="wordlist: ...", font=("Segoe UI", 11), anchor="w")
        self.lbl_st_wl.pack(fill="x", padx=12, pady=(2, 10))

        # Main Content Area
        self.content = ctk.CTkFrame(self, fg_color=BG_APP, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        self._pages: dict[str, ctk.CTkFrame] = {
            "audit": self._build_audit_page(self.content),
            "firmware": self._build_firmware_page(self.content),
            "converter": self._build_converter_page(self.content),
            "benchmark": self._build_benchmark_page(self.content),
            "settings": self._build_settings_page(self.content),
        }
        for page in self._pages.values():
            page.grid(row=0, column=0, sticky="nsew")

        self._show_page("audit")

    def _show_page(self, key: str) -> None:
        for name, btn in self._nav_buttons.items():
            if name == key:
                btn.configure(fg_color="#1E293B", text_color=ACCENT_CYAN)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_SECONDARY)
        self._pages[key].tkraise()

    # ------------------------------------------------------------------
    # Tab 1: Audit Pipeline (Capture -> Convert -> Hashcat -> Verdict)
    # ------------------------------------------------------------------
    def _build_audit_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=BG_APP, corner_radius=0)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(4, weight=1)

        # Header
        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.grid(row=0, column=0, padx=20, pady=(14, 6), sticky="ew")
        ctk.CTkLabel(
            hdr, text="End-to-End WPA2 Security Audit Pipeline", font=TITLE_FONT, text_color=TEXT_PRIMARY
        ).pack(anchor="w")
        ctk.CTkLabel(
            hdr,
            text="Capture a matched M1->M2 handshake from ESP32 (or load .hex), convert to .hc22000, and test password strength offline.",
            font=("Segoe UI", 12),
            text_color=TEXT_SECONDARY,
        ).pack(anchor="w")

        # Ethical Notice Banner
        notice = ctk.CTkFrame(
            page, fg_color="#1E1B10", border_width=1, border_color="#854D0E", corner_radius=8
        )
        notice.grid(row=1, column=0, padx=20, pady=(2, 10), sticky="ew")
        ctk.CTkLabel(
            notice,
            text="Authorized Use Only: Audit only Wi-Fi networks you own or have explicit permission to test. ESP32 capture is strictly passive (no transmit / no deauth).",
            font=("Segoe UI", 11, "bold"),
            text_color="#FDE68A",
            anchor="w",
        ).pack(fill="x", padx=12, pady=6)

        # Config Card
        cfg = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        cfg.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="ew")
        cfg.grid_columnconfigure(1, weight=1)
        cfg.grid_columnconfigure(3, weight=1)

        # Row 0: Source Toggle + Attack Toggle
        ctk.CTkLabel(cfg, text="Input Source:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=0, column=0, padx=(14, 8), pady=(12, 6), sticky="w"
        )
        self.src_mode_var = ctk.StringVar(value="Live ESP32 Serial")
        ctk.CTkSegmentedButton(
            cfg,
            values=["Live ESP32 Serial", "Existing Frames (.hex)"],
            variable=self.src_mode_var,
            command=self._on_source_mode_changed,
            selected_color=ACCENT_BLUE,
            selected_hover_color=ACCENT_BLUE_HOVER,
            unselected_color="#1E293B",
            font=("Segoe UI", 12, "bold"),
        ).grid(row=0, column=1, padx=(0, 14), pady=(12, 6), sticky="w")

        ctk.CTkLabel(cfg, text="Audit Mode:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=0, column=2, padx=(10, 8), pady=(12, 6), sticky="w"
        )
        self.atk_mode_var = ctk.StringVar(value="Dictionary (Wordlist)")
        ctk.CTkSegmentedButton(
            cfg,
            values=["Dictionary (Wordlist)", "Brute-Force Mask"],
            variable=self.atk_mode_var,
            command=self._on_attack_mode_changed,
            selected_color=ACCENT_BLUE,
            selected_hover_color=ACCENT_BLUE_HOVER,
            unselected_color="#1E293B",
            font=("Segoe UI", 12, "bold"),
        ).grid(row=0, column=3, padx=(0, 14), pady=(12, 6), sticky="w")

        # Row 1: Dynamic Source Row (Live vs File)
        self.src_live_frame = ctk.CTkFrame(cfg, fg_color="transparent")
        self.src_live_frame.grid(row=1, column=0, columnspan=2, padx=14, pady=4, sticky="ew")
        self.src_live_frame.grid_columnconfigure(0, weight=1)

        self.audit_port_var = ctk.StringVar(value="No ports found")
        self.audit_port_menu = ctk.CTkOptionMenu(
            self.src_live_frame,
            values=["No ports found"],
            variable=self.audit_port_var,
            fg_color="#1E293B",
            button_color="#334155",
            font=("Segoe UI", 12),
        )
        self.audit_port_menu.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(
            self.src_live_frame,
            text="Refresh",
            width=70,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=self._refresh_all_ports,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkLabel(self.src_live_frame, text="Timeout (s):", font=("Segoe UI", 11), text_color=TEXT_MUTED).grid(
            row=0, column=2, padx=(0, 4)
        )
        self.entry_timeout = ctk.CTkEntry(
            self.src_live_frame, width=56, font=MONO_SMALL, fg_color=BG_INPUT, border_color=BORDER_COLOR
        )
        self.entry_timeout.insert(0, str(self.settings.capture_timeout))
        self.entry_timeout.grid(row=0, column=3)

        self.src_file_frame = ctk.CTkFrame(cfg, fg_color="transparent")
        self.src_file_frame.grid(row=1, column=0, columnspan=2, padx=14, pady=4, sticky="ew")
        self.src_file_frame.grid_columnconfigure(0, weight=1)

        self.entry_frames_file = ctk.CTkEntry(
            self.src_file_frame,
            placeholder_text="Select captured frames.hex file...",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_frames_file.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkButton(
            self.src_file_frame,
            text="Browse...",
            width=78,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=self._browse_frames_file,
        ).grid(row=0, column=1)
        self.src_file_frame.grid_remove()

        # Row 1 Right: Dynamic Attack Row (Wordlist vs Mask)
        self.atk_wl_frame = ctk.CTkFrame(cfg, fg_color="transparent")
        self.atk_wl_frame.grid(row=1, column=2, columnspan=2, padx=14, pady=4, sticky="ew")
        self.atk_wl_frame.grid_columnconfigure(0, weight=1)

        self.entry_audit_wl = ctk.CTkEntry(
            self.atk_wl_frame,
            placeholder_text="Path to wordlist (e.g. rockyou.txt)...",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_audit_wl.insert(0, self.settings.wordlist_path)
        self.entry_audit_wl.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkButton(
            self.atk_wl_frame,
            text="Browse...",
            width=78,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=lambda: self._browse_file_into(
                self.entry_audit_wl,
                "Select Wordlist",
                [("Wordlists", "*.txt *.gz *.lst *.dic"), ("All Files", "*.*")],
            ),
        ).grid(row=0, column=1)

        self.atk_mask_frame = ctk.CTkFrame(cfg, fg_color="transparent")
        self.atk_mask_frame.grid(row=1, column=2, columnspan=2, padx=14, pady=4, sticky="ew")
        self.atk_mask_frame.grid_columnconfigure(0, weight=1)

        self.entry_mask = ctk.CTkEntry(
            self.atk_mask_frame,
            placeholder_text="Hashcat mask, e.g. ?d?d?d?d?d?d?d?d",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_mask.insert(0, self.settings.last_mask or "?d?d?d?d?d?d?d?d")
        self.entry_mask.bind("<KeyRelease>", lambda _e: self._update_mask_estimate())
        self.entry_mask.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        for col_idx, (lbl, pat) in enumerate(
            [("8 Digits", "?d?d?d?d?d?d?d?d"), ("9 Digits", "?d?d?d?d?d?d?d?d?d")], start=1
        ):
            ctk.CTkButton(
                self.atk_mask_frame,
                text=lbl,
                width=66,
                height=28,
                fg_color="#1E293B",
                hover_color="#334155",
                font=("Segoe UI", 11),
                command=lambda p=pat: self._set_mask_preset(p),
            ).grid(row=0, column=col_idx, padx=2)
        self.atk_mask_frame.grid_remove()

        # Row 2: SSID override + Mask keyspace hint + Action CTA buttons
        row2 = ctk.CTkFrame(cfg, fg_color="transparent")
        row2.grid(row=2, column=0, columnspan=4, padx=14, pady=(6, 12), sticky="ew")
        row2.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(row2, text="SSID (optional override):", font=("Segoe UI", 12), text_color=TEXT_SECONDARY).grid(
            row=0, column=0, padx=(0, 6)
        )
        self.entry_audit_ssid = ctk.CTkEntry(
            row2,
            width=200,
            placeholder_text="Auto-detected from ESP32 / beacon",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_audit_ssid.grid(row=0, column=1, padx=(0, 12), sticky="ew")

        self.lbl_mask_est = ctk.CTkLabel(
            row2, text="", font=("Segoe UI", 11), text_color=ACCENT_CYAN
        )
        self.lbl_mask_est.grid(row=0, column=2, padx=(0, 12))

        self.btn_run_audit = ctk.CTkButton(
            row2,
            text="Run Full Audit Pipeline",
            height=36,
            width=190,
            font=UI_BOLD,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            command=lambda: self._start_audit(capture_only=False),
        )
        self.btn_run_audit.grid(row=0, column=3, padx=(0, 6))

        self.btn_capture_only = ctk.CTkButton(
            row2,
            text="Capture & Convert Only",
            height=36,
            width=170,
            font=("Segoe UI", 12, "bold"),
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            command=lambda: self._start_audit(capture_only=True),
        )
        self.btn_capture_only.grid(row=0, column=4, padx=(0, 6))

        self.btn_cancel_audit = ctk.CTkButton(
            row2,
            text="Cancel",
            height=36,
            width=76,
            font=("Segoe UI", 12, "bold"),
            fg_color=ACCENT_RED,
            hover_color=ACCENT_RED_HOVER,
            state="disabled",
            command=self._cancel_audit,
        )
        self.btn_cancel_audit.grid(row=0, column=5)

        # Stage Tracker & Verdict Card
        pipe = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        pipe.grid(row=3, column=0, padx=20, pady=(0, 10), sticky="ew")
        pipe.grid_columnconfigure(0, weight=1)

        stages_row = ctk.CTkFrame(pipe, fg_color="transparent")
        stages_row.grid(row=0, column=0, padx=14, pady=(10, 6), sticky="ew")
        stages_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self._audit_stages: dict[str, ctk.CTkLabel] = {}
        for col, (skey, label) in enumerate(
            [
                ("capture", "1. Capture M1->M2"),
                ("convert", "2. Convert .hc22000"),
                ("crack", "3. Offline Audit"),
                ("verdict", "4. Verdict"),
            ]
        ):
            lbl = ctk.CTkLabel(
                stages_row,
                text=label,
                height=30,
                corner_radius=6,
                fg_color="#1E293B",
                text_color=TEXT_MUTED,
                font=("Segoe UI", 12, "bold"),
            )
            lbl.grid(row=0, column=col, padx=4, sticky="ew")
            self._audit_stages[skey] = lbl

        # Live Capture Telemetry + Verdict Row
        meta_row = ctk.CTkFrame(pipe, fg_color="#0D1627", corner_radius=8)
        meta_row.grid(row=1, column=0, padx=14, pady=(2, 12), sticky="ew")
        meta_row.grid_columnconfigure(1, weight=1)

        self.lbl_capture_stats = ctk.CTkLabel(
            meta_row,
            text="Frames: 0   |   M1: —   M2: —   Matched Pair: —",
            font=MONO_SMALL,
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self.lbl_capture_stats.grid(row=0, column=0, padx=12, pady=8, sticky="w")

        self.lbl_verdict = ctk.CTkLabel(
            meta_row,
            text="Verdict: Idle",
            font=UI_BOLD,
            text_color=TEXT_MUTED,
            anchor="e",
        )
        self.lbl_verdict.grid(row=0, column=1, padx=12, pady=8, sticky="e")

        # Console Output Card
        con_card = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        con_card.grid(row=4, column=0, padx=20, pady=(0, 16), sticky="nsew")
        con_card.grid_rowconfigure(1, weight=1)
        con_card.grid_columnconfigure(0, weight=1)

        con_hdr = ctk.CTkFrame(con_card, fg_color="transparent")
        con_hdr.grid(row=0, column=0, padx=14, pady=(10, 6), sticky="ew")
        con_hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(con_hdr, text="Live Pipeline Console", font=SECTION_FONT, text_color=TEXT_PRIMARY).grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkButton(
            con_hdr,
            text="Clear Log",
            width=84,
            height=26,
            fg_color="#1E293B",
            hover_color="#334155",
            font=("Segoe UI", 11),
            command=lambda: self._clear_box(self.txt_audit_log),
        ).grid(row=0, column=1, sticky="e")

        self.txt_audit_log = ctk.CTkTextbox(
            con_card,
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            text_color="#E2E8F0",
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=8,
        )
        self.txt_audit_log.grid(row=1, column=0, padx=14, pady=(0, 14), sticky="nsew")
        self.txt_audit_log.configure(state="disabled")

        return page

    # ------------------------------------------------------------------
    # Tab 2: ESP32 Firmware Flasher & Passive Network Scanner
    # ------------------------------------------------------------------
    def _build_firmware_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=BG_APP, corner_radius=0)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.grid(row=0, column=0, padx=20, pady=(14, 8), sticky="ew")
        ctk.CTkLabel(
            hdr, text="ESP32 Firmware Flasher & Passive Scanner", font=TITLE_FONT, text_color=TEXT_PRIMARY
        ).pack(anchor="w")
        ctk.CTkLabel(
            hdr,
            text="Configure TARGET_SSID or SSID_SALT and upload WPA2_Capture or WPA2_Benchmark directly to your ESP32 via arduino-cli.",
            font=("Segoe UI", 12),
            text_color=TEXT_SECONDARY,
        ).pack(anchor="w")

        ctrl = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        ctrl.grid(row=1, column=0, padx=20, pady=(0, 12), sticky="ew")
        ctrl.grid_columnconfigure(1, weight=1)
        ctrl.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(ctrl, text="Firmware Sketch:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=0, column=0, padx=(14, 8), pady=(12, 6), sticky="w"
        )
        self.fw_choice_var = ctk.StringVar(value="WPA2_Capture (Stage 1 Sniffer)")
        ctk.CTkSegmentedButton(
            ctrl,
            values=["WPA2_Capture (Stage 1 Sniffer)", "WPA2_Benchmark (Stage 0 Speed)"],
            variable=self.fw_choice_var,
            command=self._on_fw_choice_changed,
            selected_color=ACCENT_BLUE,
            selected_hover_color=ACCENT_BLUE_HOVER,
            unselected_color="#1E293B",
            font=("Segoe UI", 12, "bold"),
        ).grid(row=0, column=1, columnspan=3, padx=(0, 14), pady=(12, 6), sticky="w")

        self.lbl_fw_param = ctk.CTkLabel(
            ctrl, text="TARGET_SSID (blank = Scan-Only):", font=UI_BOLD, text_color=TEXT_SECONDARY
        )
        self.lbl_fw_param.grid(row=1, column=0, padx=(14, 8), pady=6, sticky="w")

        self.entry_fw_param = ctk.CTkEntry(
            ctrl,
            placeholder_text="Leave empty for Scan-Only, or enter your authorized SSID...",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_fw_param.insert(0, self.settings.last_ssid)
        self.entry_fw_param.grid(row=1, column=1, columnspan=3, padx=(0, 14), pady=6, sticky="ew")

        ctk.CTkLabel(ctrl, text="COM Port:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=2, column=0, padx=(14, 8), pady=6, sticky="w"
        )
        port_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        port_row.grid(row=2, column=1, padx=(0, 10), pady=6, sticky="ew")
        port_row.grid_columnconfigure(0, weight=1)

        self.fw_port_var = ctk.StringVar(value="No ports found")
        self.fw_port_menu = ctk.CTkOptionMenu(
            port_row,
            values=["No ports found"],
            variable=self.fw_port_var,
            fg_color="#1E293B",
            button_color="#334155",
            font=("Segoe UI", 12),
        )
        self.fw_port_menu.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        ctk.CTkButton(
            port_row,
            text="Refresh",
            width=70,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=self._refresh_all_ports,
        ).grid(row=0, column=1)

        ctk.CTkLabel(ctrl, text="Board:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=2, column=2, padx=(6, 8), pady=6, sticky="w"
        )
        board_names = [n for n, _ in ESP32_BOARDS]
        cur_board = next((n for n, f in ESP32_BOARDS if f == self.settings.esp32_fqbn), board_names[0])
        self.fw_board_var = ctk.StringVar(value=cur_board)
        ctk.CTkOptionMenu(
            ctrl,
            values=board_names,
            variable=self.fw_board_var,
            fg_color="#1E293B",
            button_color="#334155",
            font=("Segoe UI", 12),
        ).grid(row=2, column=3, padx=(0, 14), pady=6, sticky="ew")

        btn_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        btn_row.grid(row=3, column=0, columnspan=4, padx=14, pady=(6, 12), sticky="ew")

        self.btn_flash_fw = ctk.CTkButton(
            btn_row,
            text="Compile & Flash to ESP32",
            height=36,
            width=210,
            font=UI_BOLD,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            command=self._on_flash_firmware,
        )
        self.btn_flash_fw.pack(side="left", padx=(0, 8))

        self.btn_cancel_fw = ctk.CTkButton(
            btn_row,
            text="Cancel",
            height=36,
            width=80,
            font=("Segoe UI", 12, "bold"),
            fg_color=ACCENT_RED,
            hover_color=ACCENT_RED_HOVER,
            state="disabled",
            command=self.flasher.cancel,
        )
        self.btn_cancel_fw.pack(side="left", padx=(0, 12))

        self.btn_fw_serial = ctk.CTkButton(
            btn_row,
            text="Read Serial (Scan / Benchmark)",
            height=36,
            width=220,
            font=UI_BOLD,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            command=self._on_toggle_fw_serial,
        )
        self.btn_fw_serial.pack(side="right")

        # Bottom Split: Left = Scanned Networks Table, Right = Build & Serial Console
        split = ctk.CTkFrame(page, fg_color="transparent")
        split.grid(row=2, column=0, padx=20, pady=(0, 16), sticky="nsew")
        split.grid_columnconfigure(0, weight=2)
        split.grid_columnconfigure(1, weight=3)
        split.grid_rowconfigure(0, weight=1)

        scan_card = ctk.CTkFrame(
            split, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        scan_card.grid(row=0, column=0, padx=(0, 8), sticky="nsew")
        scan_card.grid_rowconfigure(1, weight=1)
        scan_card.grid_columnconfigure(0, weight=1)

        scan_hdr = ctk.CTkFrame(scan_card, fg_color="transparent")
        scan_hdr.grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")
        scan_hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(scan_hdr, text="ESP32 Scan Results (Click to Set Target)", font=SECTION_FONT).grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkButton(
            scan_hdr,
            text="Clear",
            width=54,
            height=24,
            fg_color="#1E293B",
            hover_color="#334155",
            font=("Segoe UI", 11),
            command=self._clear_scan_table,
        ).grid(row=0, column=1)

        self.scan_scroll = ctk.CTkScrollableFrame(scan_card, fg_color=BG_INPUT, corner_radius=8)
        self.scan_scroll.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.scan_scroll.grid_columnconfigure(0, weight=1)
        self._render_scan_table()

        log_card = ctk.CTkFrame(
            split, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        log_card.grid(row=0, column=1, padx=(8, 0), sticky="nsew")
        log_card.grid_rowconfigure(1, weight=1)
        log_card.grid_columnconfigure(0, weight=1)

        log_hdr = ctk.CTkFrame(log_card, fg_color="transparent")
        log_hdr.grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")
        log_hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(log_hdr, text="Firmware Upload & Serial Output", font=SECTION_FONT).grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkButton(
            log_hdr,
            text="Clear",
            width=54,
            height=24,
            fg_color="#1E293B",
            hover_color="#334155",
            font=("Segoe UI", 11),
            command=lambda: self._clear_box(self.txt_fw_log),
        ).grid(row=0, column=1)

        self.txt_fw_log = ctk.CTkTextbox(
            log_card,
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            text_color="#E2E8F0",
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=8,
        )
        self.txt_fw_log.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        self.txt_fw_log.configure(state="disabled")

        return page

    # ------------------------------------------------------------------
    # Tab 3: Pure-Python Converter & EAPOL Inspector (.hc22000)
    # ------------------------------------------------------------------
    def _build_converter_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=BG_APP, corner_radius=0)
        page.grid_columnconfigure(0, weight=1)
        page.grid_columnconfigure(1, weight=1)
        page.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.grid(row=0, column=0, columnspan=2, padx=20, pady=(14, 10), sticky="ew")
        hdr.grid_columnconfigure(0, weight=1)

        title_col = ctk.CTkFrame(hdr, fg_color="transparent")
        title_col.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            title_col, text="802.11 EAPOL Handshake Inspector & .hc22000 Converter", font=TITLE_FONT
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_col,
            text="Pure-Python converter (no external tools): load or paste FRAME:<hex> captures to verify matched M1->M2 pairs.",
            font=("Segoe UI", 12),
            text_color=TEXT_SECONDARY,
        ).pack(anchor="w")

        ctk.CTkButton(
            hdr,
            text="Parse & Convert to .hc22000",
            height=38,
            width=220,
            font=UI_BOLD,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            command=self._on_convert_clicked,
        ).grid(row=0, column=1, sticky="e")

        # Left Card: Raw Frames Input
        left = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        left.grid(row=1, column=0, padx=(20, 10), pady=(0, 16), sticky="nsew")
        left.grid_rowconfigure(2, weight=1)
        left.grid_columnconfigure(0, weight=1)

        l_top = ctk.CTkFrame(left, fg_color="transparent")
        l_top.grid(row=0, column=0, padx=14, pady=(12, 6), sticky="ew")
        l_top.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(l_top, text="1. Raw Captured 802.11 Frames (.hex)", font=SECTION_FONT).grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkButton(
            l_top,
            text="Open .hex File...",
            width=120,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=self._on_open_conv_hex,
        ).grid(row=0, column=1, padx=(0, 6))
        ctk.CTkButton(
            l_top,
            text="Clear",
            width=60,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=lambda: self.txt_conv_in.delete("1.0", "end"),
        ).grid(row=0, column=2)

        ssid_row = ctk.CTkFrame(left, fg_color="transparent")
        ssid_row.grid(row=1, column=0, padx=14, pady=(0, 8), sticky="ew")
        ssid_row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(ssid_row, text="SSID (optional if beacon present):", font=("Segoe UI", 12), text_color=TEXT_SECONDARY).grid(
            row=0, column=0, padx=(0, 8)
        )
        self.entry_conv_ssid = ctk.CTkEntry(
            ssid_row,
            placeholder_text="Leave blank to auto-extract from captured beacon...",
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
        )
        self.entry_conv_ssid.grid(row=0, column=1, sticky="ew")

        self.txt_conv_in = ctk.CTkTextbox(
            left,
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            text_color="#E2E8F0",
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=8,
            wrap="none",
        )
        self.txt_conv_in.grid(row=2, column=0, padx=14, pady=(0, 14), sticky="nsew")

        # Right Card: Parsed Fields & .hc22000 Output
        right = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        right.grid(row=1, column=1, padx=(10, 20), pady=(0, 16), sticky="nsew")
        right.grid_rowconfigure(2, weight=1)
        right.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(right, text="2. Parsed EAPOL Metadata & Hashcat Output", font=SECTION_FONT).grid(
            row=0, column=0, padx=14, pady=(12, 8), sticky="w"
        )

        meta = ctk.CTkFrame(right, fg_color="#0D1627", corner_radius=8)
        meta.grid(row=1, column=0, padx=14, pady=(0, 10), sticky="ew")
        meta.grid_columnconfigure(1, weight=1)

        self._conv_fields: dict[str, ctk.CTkLabel] = {}
        for r_idx, (fkey, flabel) in enumerate(
            [
                ("status", "Handshake Status:"),
                ("ssid", "SSID:"),
                ("ap", "AP MAC:"),
                ("client", "Client MAC:"),
                ("anonce", "ANonce:"),
                ("mic", "MIC:"),
            ]
        ):
            ctk.CTkLabel(meta, text=flabel, font=("Segoe UI", 12, "bold"), text_color=TEXT_SECONDARY).grid(
                row=r_idx, column=0, padx=(12, 10), pady=4, sticky="w"
            )
            val_lbl = ctk.CTkLabel(meta, text="—", font=MONO_SMALL, text_color=TEXT_PRIMARY, anchor="w")
            val_lbl.grid(row=r_idx, column=1, padx=(0, 12), pady=4, sticky="ew")
            self._conv_fields[fkey] = val_lbl

        self.txt_conv_out = ctk.CTkTextbox(
            right,
            font=MONO_SMALL,
            fg_color=BG_INPUT,
            text_color="#7DD3FC",
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=8,
            wrap="word",
        )
        self.txt_conv_out.grid(row=2, column=0, padx=14, pady=(0, 10), sticky="nsew")
        self.txt_conv_out.configure(state="disabled")

        out_btns = ctk.CTkFrame(right, fg_color="transparent")
        out_btns.grid(row=3, column=0, padx=14, pady=(0, 14), sticky="ew")
        out_btns.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            out_btns,
            text="Copy .hc22000 Line",
            height=34,
            fg_color="#1E293B",
            hover_color="#334155",
            font=UI_BOLD,
            command=self._on_copy_hc22000,
        ).grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(
            out_btns,
            text="Save .hc22000 File...",
            height=34,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=UI_BOLD,
            command=self._on_save_hc22000,
        ).grid(row=0, column=1, padx=(6, 0), sticky="ew")

        return page

    # ------------------------------------------------------------------
    # Tab 4: Benchmark & Feasibility Math Explorer (Stage 0)
    # ------------------------------------------------------------------
    def _build_benchmark_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=BG_APP, corner_radius=0)
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.grid(row=0, column=0, padx=20, pady=(14, 10), sticky="ew")
        ctk.CTkLabel(
            hdr, text="Stage 0: WPA2 PBKDF2 Feasibility & Keyspace Calculator", font=TITLE_FONT
        ).pack(anchor="w")
        ctk.CTkLabel(
            hdr,
            text="Explore why 4096-iteration PBKDF2-HMAC-SHA1 makes ESP32 brute-forcing infeasible, while short/weak passwords fall fast on a GPU.",
            font=("Segoe UI", 12),
            text_color=TEXT_SECONDARY,
        ).pack(anchor="w")

        scroll = ctk.CTkScrollableFrame(page, fg_color="transparent")
        scroll.grid(row=1, column=0, padx=16, pady=(0, 14), sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        # Interactive Controls Card
        calc = ctk.CTkFrame(
            scroll, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        calc.grid(row=0, column=0, padx=4, pady=(0, 12), sticky="ew")
        calc.grid_columnconfigure((1, 3), weight=1)

        ctk.CTkLabel(calc, text="Interactive Password Strength Estimator", font=SECTION_FONT).grid(
            row=0, column=0, columnspan=4, padx=16, pady=(12, 8), sticky="w"
        )

        ctk.CTkLabel(calc, text="ESP32 Speed (H/s):", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=1, column=0, padx=(16, 8), pady=6, sticky="w"
        )
        self.entry_esp_rate = ctk.CTkEntry(
            calc, font=MONO_SMALL, fg_color=BG_INPUT, border_color=BORDER_COLOR
        )
        self.entry_esp_rate.insert(0, f"{self.settings.esp32_rate_hps:.1f}")
        self.entry_esp_rate.bind("<KeyRelease>", lambda _e: self._update_math_calculator())
        self.entry_esp_rate.grid(row=1, column=1, padx=(0, 14), pady=6, sticky="ew")

        ctk.CTkLabel(calc, text="Laptop GPU Speed (H/s):", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=1, column=2, padx=(10, 8), pady=6, sticky="w"
        )
        self.entry_gpu_rate = ctk.CTkEntry(
            calc, font=MONO_SMALL, fg_color=BG_INPUT, border_color=BORDER_COLOR
        )
        self.entry_gpu_rate.insert(0, f"{int(self.settings.gpu_rate_hps)}")
        self.entry_gpu_rate.bind("<KeyRelease>", lambda _e: self._update_math_calculator())
        self.entry_gpu_rate.grid(row=1, column=3, padx=(0, 16), pady=6, sticky="ew")

        ctk.CTkLabel(calc, text="Character Set:", font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=2, column=0, padx=(16, 8), pady=6, sticky="w"
        )
        self.charset_var = ctk.StringVar(value=list(CHARSET_PRESETS.keys())[0])
        ctk.CTkOptionMenu(
            calc,
            values=list(CHARSET_PRESETS.keys()),
            variable=self.charset_var,
            command=lambda _v: self._update_math_calculator(),
            fg_color="#1E293B",
            button_color="#334155",
        ).grid(row=2, column=1, padx=(0, 14), pady=6, sticky="ew")

        self.lbl_pw_len = ctk.CTkLabel(calc, text="Password Length: 9 chars", font=UI_BOLD, text_color=ACCENT_CYAN)
        self.lbl_pw_len.grid(row=2, column=2, padx=(10, 8), pady=6, sticky="w")

        self.slider_pw_len = ctk.CTkSlider(
            calc,
            from_=6,
            to=16,
            number_of_steps=10,
            progress_color=ACCENT_BLUE,
            command=lambda _v: self._update_math_calculator(),
        )
        self.slider_pw_len.set(9)
        self.slider_pw_len.grid(row=2, column=3, padx=(0, 16), pady=6, sticky="ew")

        # 3 Big Metric Tiles
        tiles = ctk.CTkFrame(calc, fg_color="transparent")
        tiles.grid(row=3, column=0, columnspan=4, padx=14, pady=(10, 8), sticky="ew")
        tiles.grid_columnconfigure((0, 1, 2), weight=1)

        self.lbl_tile_ks = self._make_metric_tile(tiles, 0, "TOTAL KEYSPACE", "—", ACCENT_CYAN)
        self.lbl_tile_esp = self._make_metric_tile(tiles, 1, "ESP32 EXHAUST TIME", "—", ACCENT_PURPLE)
        self.lbl_tile_gpu = self._make_metric_tile(tiles, 2, "LAPTOP GPU EXHAUST TIME", "—", ACCENT_AMBER)

        self.lbl_rating = ctk.CTkLabel(
            calc,
            text="Rating",
            height=34,
            corner_radius=8,
            fg_color="#0D1627",
            font=UI_BOLD,
        )
        self.lbl_rating.grid(row=4, column=0, columnspan=4, padx=16, pady=(4, 14), sticky="ew")

        # Benchmark Comparison Table Card
        self.bench_table_card = ctk.CTkFrame(
            scroll, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        self.bench_table_card.grid(row=1, column=0, padx=4, pady=(0, 12), sticky="ew")

        return page

    def _make_metric_tile(
        self, parent: ctk.CTkFrame, col: int, title: str, value: str, color: str
    ) -> ctk.CTkLabel:
        tile = ctk.CTkFrame(parent, fg_color="#0D1627", corner_radius=10, border_width=1, border_color=BORDER_COLOR)
        tile.grid(row=0, column=col, padx=5, sticky="ew")
        ctk.CTkLabel(tile, text=title, font=("Segoe UI", 10, "bold"), text_color=TEXT_MUTED).pack(
            pady=(10, 2)
        )
        val_lbl = ctk.CTkLabel(tile, text=value, font=("Segoe UI", 18, "bold"), text_color=color)
        val_lbl.pack(pady=(0, 12))
        return val_lbl

    def _update_math_calculator(self) -> None:
        try:
            esp_rate = max(0.1, float(self.entry_esp_rate.get().strip()))
        except ValueError:
            esp_rate = 18.0
        try:
            gpu_rate = max(1.0, float(self.entry_gpu_rate.get().strip()))
        except ValueError:
            gpu_rate = 140000.0

        length = int(round(self.slider_pw_len.get()))
        self.lbl_pw_len.configure(text=f"Password Length: {length} chars")
        alphabet = CHARSET_PRESETS.get(self.charset_var.get(), 10)
        keyspace = float(alphabet) ** length

        esp_sec = keyspace / esp_rate
        gpu_sec = keyspace / gpu_rate

        self.lbl_tile_ks.configure(text=format_big_number(keyspace))
        self.lbl_tile_esp.configure(text=format_duration(esp_sec))
        self.lbl_tile_gpu.configure(text=format_duration(gpu_sec))

        rating_text, rating_color = rate_security(gpu_sec)
        self.lbl_rating.configure(text=rating_text, text_color=rating_color)

        self._rebuild_benchmark_table(esp_rate, gpu_rate)

    def _rebuild_benchmark_table(self, esp_rate: float, gpu_rate: float) -> None:
        for child in self.bench_table_card.winfo_children():
            child.destroy()

        ctk.CTkLabel(
            self.bench_table_card,
            text=f"Reference Keyspace Table  (ESP32 @ {esp_rate:.1f} H/s  vs  GPU @ {gpu_rate:,.0f} H/s)",
            font=SECTION_FONT,
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 8))

        table = ctk.CTkFrame(self.bench_table_card, fg_color="transparent")
        table.pack(fill="x", padx=14, pady=(0, 14))
        for col, w in enumerate((3, 2, 2, 2)):
            table.grid_columnconfigure(col, weight=w)

        for col, htext in enumerate(("Password Space", "Total Guesses", "ESP32 Time", "Laptop GPU Time")):
            ctk.CTkLabel(
                table,
                text=htext,
                font=("Segoe UI", 12, "bold"),
                text_color=ACCENT_CYAN,
                fg_color="#0D1627",
                height=30,
                anchor="w",
                padx=10,
            ).grid(row=0, column=col, sticky="ew", padx=1, pady=1)

        presets = [
            ("8 digits (0-9)", 10**8),
            ("9 digits (0-9, Report Test)", 10**9),
            ("8 chars, lowercase (26)", 26**8),
            ("8 chars, alphanumeric (62)", 62**8),
            ("8 chars, printable ASCII (95)", 95**8),
            ("10 chars, printable ASCII (95)", 95**10),
            ("12 chars, printable ASCII (95)", 95**12),
        ]
        for r_idx, (label, ks) in enumerate(presets, start=1):
            bg = "#0F172A" if r_idx % 2 == 1 else "#162238"
            vals = (label, format_big_number(ks), format_duration(ks / esp_rate), format_duration(ks / gpu_rate))
            for c_idx, val in enumerate(vals):
                ctk.CTkLabel(
                    table,
                    text=val,
                    font=MONO_SMALL if c_idx > 0 else ("Segoe UI", 12),
                    text_color=TEXT_PRIMARY if c_idx < 3 else ACCENT_CYAN,
                    fg_color=bg,
                    height=28,
                    anchor="w",
                    padx=10,
                ).grid(row=r_idx, column=c_idx, sticky="ew", padx=1, pady=1)

    # ------------------------------------------------------------------
    # Tab 5: Settings
    # ------------------------------------------------------------------
    def _build_settings_page(self, parent: ctk.CTkFrame) -> ctk.CTkFrame:
        page = ctk.CTkFrame(parent, fg_color=BG_APP, corner_radius=0)
        page.grid_columnconfigure(0, weight=1)

        hdr = ctk.CTkFrame(page, fg_color="transparent")
        hdr.grid(row=0, column=0, padx=20, pady=(14, 10), sticky="ew")
        hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(hdr, text="Toolchain & Output Settings", font=TITLE_FONT).grid(row=0, column=0, sticky="w")
        ctk.CTkButton(
            hdr,
            text="Save Settings",
            width=140,
            height=36,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=UI_BOLD,
            command=self._on_save_settings,
        ).grid(row=0, column=1, sticky="e")

        card = ctk.CTkFrame(
            page, fg_color=BG_CARD, border_width=1, border_color=BORDER_COLOR, corner_radius=12
        )
        card.grid(row=1, column=0, padx=20, pady=(0, 14), sticky="ew")
        card.grid_columnconfigure(1, weight=1)

        tc_hdr = ctk.CTkFrame(card, fg_color="transparent")
        tc_hdr.grid(row=0, column=0, columnspan=3, padx=16, pady=(12, 8), sticky="ew")
        tc_hdr.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(tc_hdr, text="External Binaries & Directories", font=SECTION_FONT).grid(
            row=0, column=0, sticky="w"
        )
        ctk.CTkButton(
            tc_hdr,
            text="Auto-Detect Paths",
            width=150,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=self._on_autodetect_settings,
        ).grid(row=0, column=1, sticky="e")

        self.entry_set_cli = self._add_settings_path(
            card, 1, "arduino-cli.exe:", self.settings.arduino_cli_path, is_dir=False
        )
        self.entry_set_hc = self._add_settings_path(
            card, 2, "hashcat.exe:", self.settings.hashcat_path, is_dir=False
        )
        self.entry_set_wl = self._add_settings_path(
            card, 3, "Default Wordlist:", self.settings.wordlist_path, is_dir=False
        )
        self.entry_set_out = self._add_settings_path(
            card, 4, "Captures Output Dir:", self.settings.out_dir, is_dir=True
        )
        ctk.CTkFrame(card, height=10, fg_color="transparent").grid(row=5, column=0)

        return page

    def _add_settings_path(
        self, parent: ctk.CTkFrame, row: int, label: str, initial: str, is_dir: bool
    ) -> ctk.CTkEntry:
        ctk.CTkLabel(parent, text=label, font=UI_BOLD, text_color=TEXT_SECONDARY).grid(
            row=row, column=0, padx=(16, 8), pady=8, sticky="w"
        )
        entry = ctk.CTkEntry(parent, font=MONO_SMALL, fg_color=BG_INPUT, border_color=BORDER_COLOR)
        entry.insert(0, initial)
        entry.grid(row=row, column=1, padx=(0, 8), pady=8, sticky="ew")
        ctk.CTkButton(
            parent,
            text="Browse...",
            width=86,
            height=28,
            fg_color="#1E293B",
            hover_color="#334155",
            command=lambda e=entry, d=is_dir: self._browse_setting(e, d),
        ).grid(row=row, column=2, padx=(0, 16), pady=8)
        return entry

    def _browse_setting(self, entry: ctk.CTkEntry, is_dir: bool) -> None:
        if is_dir:
            chosen = filedialog.askdirectory(title="Select Captures Output Folder")
        else:
            chosen = filedialog.askopenfilename(title="Select File")
        if chosen:
            entry.delete(0, "end")
            entry.insert(0, chosen)

    # ------------------------------------------------------------------
    # Actions & Handlers
    # ------------------------------------------------------------------
    def _browse_file_into(self, entry: ctk.CTkEntry, title: str, filetypes: list) -> None:
        chosen = filedialog.askopenfilename(title=title, filetypes=filetypes)
        if chosen:
            entry.delete(0, "end")
            entry.insert(0, chosen)

    def _browse_frames_file(self) -> None:
        self._browse_file_into(
            self.entry_frames_file,
            "Select Captured Frames (.hex)",
            [("Hex Capture", "*.hex *.txt"), ("All Files", "*.*")],
        )

    def _on_source_mode_changed(self, value: str) -> None:
        if value == "Live ESP32 Serial":
            self.src_file_frame.grid_remove()
            self.src_live_frame.grid()
        else:
            self.src_live_frame.grid_remove()
            self.src_file_frame.grid()

    def _on_attack_mode_changed(self, value: str) -> None:
        if value == "Dictionary (Wordlist)":
            self.atk_mask_frame.grid_remove()
            self.atk_wl_frame.grid()
        else:
            self.atk_wl_frame.grid_remove()
            self.atk_mask_frame.grid()
        self._update_mask_estimate()

    def _set_mask_preset(self, pattern: str) -> None:
        self.entry_mask.delete(0, "end")
        self.entry_mask.insert(0, pattern)
        self._update_mask_estimate()

    def _update_mask_estimate(self) -> None:
        if self.atk_mode_var.get() != "Brute-Force Mask":
            self.lbl_mask_est.configure(text="")
            return
        mask = self.entry_mask.get().strip()
        ks = compute_mask_keyspace(mask)
        if ks <= 0:
            self.lbl_mask_est.configure(text="")
            return
        gpu_sec = ks / max(1.0, self.settings.gpu_rate_hps)
        self.lbl_mask_est.configure(
            text=f"Keyspace: {format_big_number(ks)}  (~{format_duration(gpu_sec)} @ GPU)"
        )

    def _refresh_all_ports(self) -> None:
        self._ports = list_serial_ports()
        labels = [p.label for p in self._ports] if self._ports else ["No ports found"]
        preferred = self.settings.last_com_port
        selected = next((p.label for p in self._ports if p.device == preferred), labels[0])

        for menu, var in ((self.audit_port_menu, self.audit_port_var), (self.fw_port_menu, self.fw_port_var)):
            menu.configure(values=labels)
            var.set(selected)

    def _port_from_label(self, label: str) -> str:
        for p in self._ports:
            if p.label == label:
                return p.device
        return ""

    def _reset_audit_visuals(self) -> None:
        labels = {
            "capture": "1. Capture M1->M2",
            "convert": "2. Convert .hc22000",
            "crack": "3. Offline Audit",
            "verdict": "4. Verdict",
        }
        for k, txt in labels.items():
            self._audit_stages[k].configure(text=txt, fg_color="#1E293B", text_color=TEXT_MUTED)
        self.lbl_capture_stats.configure(text="Frames: 0   |   M1: —   M2: —   Matched Pair: —")
        self.lbl_verdict.configure(text="Verdict: Running...", text_color=ACCENT_CYAN)

    def _start_audit(self, capture_only: bool) -> None:
        if self.serial_reader.is_running:
            self.serial_reader.stop()
            self._update_fw_serial_btn(False)

        mode = "live" if self.src_mode_var.get() == "Live ESP32 Serial" else "file"
        port = self._port_from_label(self.audit_port_var.get())
        frames_file = self.entry_frames_file.get().strip()
        ssid_override = self.entry_audit_ssid.get().strip()
        wordlist = self.entry_audit_wl.get().strip()
        mask = self.entry_mask.get().strip()
        if capture_only:
            attack_mode = "capture_only"
        elif self.atk_mode_var.get() == "Brute-Force Mask":
            attack_mode = "mask"
        else:
            attack_mode = "wordlist"

        try:
            timeout_sec = max(5, int(self.entry_timeout.get().strip()))
        except ValueError:
            timeout_sec = 120

        self.settings.last_com_port = port or self.settings.last_com_port
        self.settings.capture_timeout = timeout_sec
        self.settings.wordlist_path = wordlist or self.settings.wordlist_path
        self.settings.last_mask = mask or self.settings.last_mask
        save_settings(self.settings)

        self._reset_audit_visuals()
        self._clear_box(self.txt_audit_log)
        self.btn_run_audit.configure(state="disabled")
        self.btn_capture_only.configure(state="disabled")
        self.btn_cancel_audit.configure(state="normal")

        self.pipeline.start(
            mode=mode,
            port=port,
            baud=self.settings.baud_rate,
            timeout_sec=timeout_sec,
            frames_file=frames_file,
            ssid_override=ssid_override,
            attack_mode=attack_mode,
            wordlist_path=wordlist,
            mask_pattern=mask,
            hashcat_path=self.settings.hashcat_path,
            out_dir=self.settings.out_dir,
            on_log=lambda line: self._ui_queue.put(("audit_log", line)),
            on_stage=lambda s, st: self._ui_queue.put(("audit_stage", s, st)),
            on_capture_progress=lambda n, m1, m2, ok: self._ui_queue.put(("audit_cap", n, m1, m2, ok)),
            on_done=lambda v: self._ui_queue.put(("audit_done", v)),
        )

    def _cancel_audit(self) -> None:
        self.pipeline.cancel()
        self._append_box(self.txt_audit_log, "\n[Cancelling audit pipeline...]\n")

    # Firmware tab handlers
    def _on_fw_choice_changed(self, value: str) -> None:
        self.entry_fw_param.delete(0, "end")
        if "Benchmark" in value:
            self.lbl_fw_param.configure(text="SSID_SALT (for PBKDF2 test):")
            self.entry_fw_param.configure(placeholder_text="Default: MyHomeNetwork")
            self.entry_fw_param.insert(0, "MyHomeNetwork")
        else:
            self.lbl_fw_param.configure(text="TARGET_SSID (blank = Scan-Only):")
            self.entry_fw_param.configure(
                placeholder_text="Leave empty for Scan-Only, or enter your authorized SSID..."
            )
            self.entry_fw_param.insert(0, self.settings.last_ssid)

    def _on_flash_firmware(self) -> None:
        port = self._port_from_label(self.fw_port_var.get())
        if not port:
            messagebox.showwarning("No COM Port", "Connect your ESP32 over USB and click Refresh.")
            return
        if self.serial_reader.is_running:
            self.serial_reader.stop()
            self._update_fw_serial_btn(False)

        choice = self.fw_choice_var.get()
        param = self.entry_fw_param.get().strip()
        try:
            if "Benchmark" in choice:
                sketch_name = "WPA2_Benchmark"
                code = prepare_benchmark_sketch(param)
            else:
                sketch_name = "WPA2_Capture"
                code = prepare_capture_sketch(param)
                self.settings.last_ssid = param
        except FileNotFoundError as exc:
            messagebox.showerror("Firmware Missing", str(exc))
            return

        fqbn = next((f for n, f in ESP32_BOARDS if n == self.fw_board_var.get()), "esp32:esp32:esp32")
        self.settings.esp32_fqbn = fqbn
        self.settings.last_com_port = port
        save_settings(self.settings)

        self._clear_box(self.txt_fw_log)
        self._append_box(self.txt_fw_log, f"=== Compiling & Uploading {sketch_name}.ino to {port} ({fqbn}) ===\n")
        self.btn_flash_fw.configure(state="disabled", text="Flashing ESP32...")
        self.btn_cancel_fw.configure(state="normal")
        self.btn_fw_serial.configure(state="disabled")

        self.flasher.flash_sketch(
            arduino_cli=self.settings.arduino_cli_path,
            sketch_name=sketch_name,
            sketch_code=code,
            port=port,
            fqbn=fqbn,
            on_log=lambda line: self._ui_queue.put(("fw_log", line)),
            on_done=lambda ok, msg: self._ui_queue.put(("fw_done", ok, msg)),
        )

    def _on_toggle_fw_serial(self) -> None:
        if self.serial_reader.is_running:
            self.serial_reader.stop()
            self._update_fw_serial_btn(False)
            self._append_box(self.txt_fw_log, "\n--- Serial Closed ---\n")
            return

        port = self._port_from_label(self.fw_port_var.get())
        if not port:
            messagebox.showwarning("No COM Port", "Select a COM port first.")
            return

        ok, msg = self.serial_reader.start(
            port=port,
            baud=self.settings.baud_rate,
            reset_board=True,
            on_line=lambda line: self._ui_queue.put(("fw_log", line)),
            on_network=lambda net: self._ui_queue.put(("scan_net", net)),
            on_bench_rate=lambda rate: self._ui_queue.put(("bench_rate", rate)),
            on_closed=lambda reason: self._ui_queue.put(("fw_serial_closed", reason)),
        )
        if not ok:
            messagebox.showerror("Serial Error", msg)
            return
        self._append_box(self.txt_fw_log, f"--- {msg} (resetting ESP32) ---\n")
        self._update_fw_serial_btn(True)

    def _update_fw_serial_btn(self, connected: bool) -> None:
        if connected:
            self.btn_fw_serial.configure(
                text="Stop Reading Serial", fg_color=ACCENT_RED, hover_color=ACCENT_RED_HOVER
            )
        else:
            self.btn_fw_serial.configure(
                text="Read Serial (Scan / Benchmark)", fg_color=ACCENT_GREEN, hover_color=ACCENT_GREEN_HOVER
            )

    def _clear_scan_table(self) -> None:
        self._scanned_networks.clear()
        self._render_scan_table()

    def _render_scan_table(self) -> None:
        for child in self.scan_scroll.winfo_children():
            child.destroy()

        if not self._scanned_networks:
            ctk.CTkLabel(
                self.scan_scroll,
                text="Flash WPA2_Capture with blank TARGET_SSID and click 'Read Serial' to list nearby networks.",
                font=("Segoe UI", 12),
                text_color=TEXT_MUTED,
                wraplength=360,
                justify="center",
            ).pack(pady=28, padx=14)
            return

        nets = sorted(self._scanned_networks.values(), key=lambda n: n.rssi, reverse=True)
        for net in nets:
            row = ctk.CTkFrame(self.scan_scroll, fg_color="#111C30", corner_radius=8)
            row.pack(fill="x", padx=4, pady=3)
            row.grid_columnconfigure(0, weight=1)

            info = ctk.CTkFrame(row, fg_color="transparent")
            info.grid(row=0, column=0, padx=10, pady=6, sticky="w")
            ctk.CTkLabel(info, text=net.ssid, font=UI_BOLD, text_color=TEXT_PRIMARY, anchor="w").pack(anchor="w")
            ctk.CTkLabel(
                info,
                text=f"Ch {net.channel}  |  {net.rssi} dBm  |  {net.bssid}",
                font=MONO_SMALL,
                text_color=TEXT_MUTED,
                anchor="w",
            ).pack(anchor="w")

            if net.ssid != "<hidden>":
                ctk.CTkButton(
                    row,
                    text="Use SSID",
                    width=76,
                    height=28,
                    fg_color=ACCENT_BLUE,
                    hover_color=ACCENT_BLUE_HOVER,
                    font=("Segoe UI", 11, "bold"),
                    command=lambda s=net.ssid: self._select_scanned_ssid(s),
                ).grid(row=0, column=1, padx=8)

    def _select_scanned_ssid(self, ssid: str) -> None:
        self.fw_choice_var.set("WPA2_Capture (Stage 1 Sniffer)")
        self._on_fw_choice_changed("WPA2_Capture (Stage 1 Sniffer)")
        self.entry_fw_param.delete(0, "end")
        self.entry_fw_param.insert(0, ssid)
        self.entry_audit_ssid.delete(0, "end")
        self.entry_audit_ssid.insert(0, ssid)

    # Converter tab handlers
    def _on_open_conv_hex(self) -> None:
        path = filedialog.askopenfilename(
            title="Open Captured Frames (.hex)",
            filetypes=[("Hex Capture", "*.hex *.txt"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            self.txt_conv_in.delete("1.0", "end")
            self.txt_conv_in.insert("1.0", text)
            self._on_convert_clicked()
        except OSError as exc:
            messagebox.showerror("Read Error", str(exc))

    def _on_convert_clicked(self) -> None:
        raw_text = self.txt_conv_in.get("1.0", "end-1c")
        frames, _ = parse_hex_lines(raw_text)
        ssid_ov = self.entry_conv_ssid.get().strip()
        ana = analyze_frames(frames, ssid_ov)
        self._last_analysis = ana
        self._last_hc22000_line = ana.hc22000_line

        if ana.hc22000_line:
            self._conv_fields["status"].configure(
                text=f"Matched M1->M2 pair OK ({ana.total_frames} frames, {ana.eapol_count} EAPOL)",
                text_color=ACCENT_GREEN,
            )
        else:
            self._conv_fields["status"].configure(
                text=ana.error or "No valid handshake found", text_color=ACCENT_RED
            )

        self._conv_fields["ssid"].configure(text=ssid_ov or ana.detected_ssid or "—")
        self._conv_fields["ap"].configure(text=ana.ap_mac or "—")
        self._conv_fields["client"].configure(text=ana.client_mac or "—")
        self._conv_fields["anonce"].configure(text=(ana.anonce_hex[:32] + "...") if ana.anonce_hex else "—")
        self._conv_fields["mic"].configure(text=ana.mic_hex or "—")

        self.txt_conv_out.configure(state="normal")
        self.txt_conv_out.delete("1.0", "end")
        if ana.hc22000_line:
            self.txt_conv_out.insert("1.0", ana.hc22000_line)
        else:
            self.txt_conv_out.insert("1.0", ana.error)
        self.txt_conv_out.configure(state="disabled")

    def _on_copy_hc22000(self) -> None:
        if not self._last_hc22000_line:
            messagebox.showinfo("Nothing to Copy", "Convert a valid handshake first.")
            return
        self.clipboard_clear()
        self.clipboard_append(self._last_hc22000_line)
        messagebox.showinfo("Copied", "hashcat -m 22000 line copied to clipboard.")

    def _on_save_hc22000(self) -> None:
        if not self._last_hc22000_line:
            messagebox.showinfo("Nothing to Save", "Convert a valid handshake first.")
            return
        dest = filedialog.asksaveasfilename(
            title="Save .hc22000 Hash File",
            defaultextension=".hc22000",
            initialfile="out.hc22000",
            filetypes=[("Hashcat 22000", "*.hc22000"), ("All Files", "*.*")],
        )
        if not dest:
            return
        Path(dest).write_text(self._last_hc22000_line + "\n", encoding="utf-8")
        messagebox.showinfo("Saved", f"Saved hashcat file to:\n{dest}")

    # Settings handlers
    def _on_autodetect_settings(self) -> None:
        cli = detect_arduino_cli()
        hc = detect_hashcat()
        wl = detect_wordlist()
        for entry, val in ((self.entry_set_cli, cli), (self.entry_set_hc, hc), (self.entry_set_wl, wl)):
            if val:
                entry.delete(0, "end")
                entry.insert(0, val)
        self._on_save_settings(silent=True)
        messagebox.showinfo(
            "Auto-Detection",
            f"arduino-cli: {cli or 'Not found'}\n"
            f"hashcat: {hc or 'Not found'}\n"
            f"wordlist: {wl or 'Not found'}",
        )

    def _on_save_settings(self, silent: bool = False) -> None:
        self.settings.arduino_cli_path = self.entry_set_cli.get().strip()
        self.settings.hashcat_path = self.entry_set_hc.get().strip()
        self.settings.wordlist_path = self.entry_set_wl.get().strip()
        self.settings.out_dir = self.entry_set_out.get().strip() or self.settings.out_dir
        save_settings(self.settings)

        if self.settings.wordlist_path:
            self.entry_audit_wl.delete(0, "end")
            self.entry_audit_wl.insert(0, self.settings.wordlist_path)

        self._update_status_badges()
        if not silent:
            messagebox.showinfo("Saved", "Settings saved.")

    def _update_status_badges(self) -> None:
        cli_ok = bool(self.settings.arduino_cli_path and os.path.isfile(self.settings.arduino_cli_path))
        hc_ok = bool(self.settings.hashcat_path and os.path.isfile(self.settings.hashcat_path))
        wl_ok = bool(self.settings.wordlist_path and os.path.isfile(self.settings.wordlist_path))

        self.lbl_st_cli.configure(
            text="arduino-cli: Ready" if cli_ok else "arduino-cli: Not set",
            text_color=ACCENT_GREEN if cli_ok else ACCENT_AMBER,
        )
        self.lbl_st_hc.configure(
            text="hashcat: Ready" if hc_ok else "hashcat: Not set",
            text_color=ACCENT_GREEN if hc_ok else ACCENT_AMBER,
        )
        self.lbl_st_wl.configure(
            text="wordlist: Ready" if wl_ok else "wordlist: Not set",
            text_color=ACCENT_GREEN if wl_ok else TEXT_MUTED,
        )

    def _on_open_report(self) -> None:
        pdf = resolve_report_pdf()
        if not pdf:
            messagebox.showinfo("Report Not Found", "REPORT.pdf was not found next to the app.")
            return
        try:
            os.startfile(str(pdf))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror("Open Error", str(exc))

    # ------------------------------------------------------------------
    # Thread-Safe UI Queue Pump & Helpers
    # ------------------------------------------------------------------
    def _append_box(self, box: ctk.CTkTextbox, text: str) -> None:
        box.configure(state="normal")
        box.insert("end", text)
        box.see("end")
        box.configure(state="disabled")

    def _clear_box(self, box: ctk.CTkTextbox) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.configure(state="disabled")

    def _apply_stage_style(self, stage: str, state: str) -> None:
        lbl = self._audit_stages.get(stage)
        if not lbl:
            return
        if state == "active":
            lbl.configure(fg_color="#0C4A6E", text_color="#7DD3FC")
        elif state == "done":
            lbl.configure(fg_color="#065F46", text_color="#6EE7B7")
        elif state == "error":
            lbl.configure(fg_color="#7F1D1D", text_color="#FCA5A5")

    def _poll_ui_queue(self) -> None:
        for _ in range(60):
            try:
                item = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            kind = item[0]

            if kind == "audit_log":
                self._append_box(self.txt_audit_log, item[1])
            elif kind == "audit_stage":
                self._apply_stage_style(item[1], item[2])
            elif kind == "audit_cap":
                n, m1, m2, ok = item[1], item[2], item[3], item[4]
                self.lbl_capture_stats.configure(
                    text=(
                        f"Frames: {n}   |   M1: {'YES' if m1 else '—'}   "
                        f"M2: {'YES' if m2 else '—'}   Matched Pair: {'READY' if ok else 'waiting...'}"
                    ),
                    text_color=ACCENT_GREEN if ok else ACCENT_CYAN,
                )
            elif kind == "audit_done":
                verdict: AuditVerdict = item[1]
                self.btn_run_audit.configure(state="normal")
                self.btn_capture_only.configure(state="normal")
                self.btn_cancel_audit.configure(state="disabled")
                if verdict.status == "cracked":
                    self.lbl_verdict.configure(
                        text=f"WEAK PASSWORD RECOVERED: {verdict.password}  ({verdict.elapsed_sec:.1f}s)",
                        text_color="#FCA5A5",
                    )
                elif verdict.status == "exhausted":
                    self.lbl_verdict.configure(
                        text=f"STRONG / NOT CRACKED ({verdict.elapsed_sec:.1f}s)",
                        text_color="#6EE7B7",
                    )
                elif verdict.status == "captured_only":
                    self.lbl_verdict.configure(
                        text=f"Captured & Converted ({verdict.ssid}) -> out.hc22000",
                        text_color=ACCENT_CYAN,
                    )
                else:
                    self.lbl_verdict.configure(text=f"{verdict.status.upper()}: {verdict.detail}", text_color=ACCENT_AMBER)
                self._append_box(self.txt_audit_log, f"\n=== VERDICT ({verdict.status.upper()}): {verdict.detail} ===\n")
            elif kind == "fw_log":
                self._append_box(self.txt_fw_log, item[1])
            elif kind == "fw_done":
                ok, msg = item[1], item[2]
                self.btn_flash_fw.configure(state="normal", text="Compile & Flash to ESP32")
                self.btn_cancel_fw.configure(state="disabled")
                self.btn_fw_serial.configure(state="normal")
                self._append_box(self.txt_fw_log, f"\n=== {msg} ===\n")
                if ok:
                    self.after(400, self._on_toggle_fw_serial)
                else:
                    messagebox.showerror("Upload Failed", msg)
            elif kind == "scan_net":
                net: ScannedNetwork = item[1]
                self._scanned_networks[net.bssid] = net
                self._render_scan_table()
            elif kind == "bench_rate":
                rate: float = item[1]
                self.settings.esp32_rate_hps = rate
                save_settings(self.settings)
                self.entry_esp_rate.delete(0, "end")
                self.entry_esp_rate.insert(0, f"{rate:.1f}")
                self._update_math_calculator()
            elif kind == "fw_serial_closed":
                self._update_fw_serial_btn(False)
                self._append_box(self.txt_fw_log, f"\n--- {item[1]} ---\n")

        self.after(40, self._poll_ui_queue)

    def _on_close(self) -> None:
        self.pipeline.cancel()
        self.flasher.cancel()
        self.serial_reader.stop()
        save_settings(self.settings)
        self.destroy()
