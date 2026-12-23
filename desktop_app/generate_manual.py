#!/usr/bin/env python3
"""Generate an illustrated PDF User Manual for ESP32_WPA2_Audit.exe."""

from __future__ import annotations

import os
from pathlib import Path

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "USER_MANUAL.pdf"
DEFAULT_SHOTS = Path(
    r"C:\Users\AWAN\.gemini\antigravity\brain\1b68b7bc-99bf-4a38-b35e-5634015eeece\scratch\manual_shots"
)


class ManualCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def _draw_chrome(self, total: int):
        self.saveState()
        self.setFont("Helvetica", 8.5)
        self.setFillColor(colors.HexColor("#64748B"))
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        if self._pageNumber > 1:
            self.drawString(50, 756, "ESP32 WPA2 Security Audit — Desktop App User Manual")
            self.line(50, 748, 562, 748)
        self.line(50, 44, 562, 44)
        self.drawString(50, 32, "ESP32 WPA2 Security Audit  |  Authorized & Educational Use Only")
        self.drawRightString(562, 32, f"Page {self._pageNumber} of {total}")
        self.restoreState()


def _fit_screenshot(path: Path, max_w: float = 510.0, max_h: float = 310.0) -> Table | None:
    if not path.is_file():
        return None
    with PILImage.open(path) as im:
        w, h = im.size
    scale = min(max_w / w, max_h / h)
    img = Image(str(path), width=w * scale, height=h * scale)
    wrapper = Table([[img]], colWidths=[w * scale + 4])
    wrapper.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#334155")),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0B1120")),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    return wrapper


def _callout(title: str, body: str, bg_hex: str, border_hex: str, title_hex: str, styles: dict) -> Table:
    content = Paragraph(f"<b><font color='{title_hex}'>{title}</font></b><br/>{body}", styles["callout"])
    box = Table([[content]], colWidths=[512])
    box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg_hex)),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, colors.HexColor(border_hex)),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return box


def _styled_table(data: list[list[str]], col_widths: list[float], header_bg: str = "#0F172A") -> Table:
    hdr_style = ParagraphStyle(
        "TblHdr", fontName="Helvetica-Bold", fontSize=8.3, leading=10.5, textColor=colors.white
    )
    cell_style = ParagraphStyle(
        "TblCell", fontName="Helvetica", fontSize=8.0, leading=10.5, textColor=colors.HexColor("#1E293B")
    )
    wrapped = [
        [Paragraph(str(cell), hdr_style) for cell in data[0]],
        *[[Paragraph(str(cell), cell_style) for cell in row] for row in data[1:]],
    ]
    t = Table(wrapped, colWidths=col_widths)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                ("TOPPADDING", (0, 0), (-1, 0), 5.5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5.5),
                ("TOPPADDING", (0, 1), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    return t


def build_manual(output_pdf: Path = DEFAULT_OUT, shots_dir: Path = DEFAULT_SHOTS) -> None:
    doc = SimpleDocTemplate(
        str(output_pdf),
        pagesize=letter,
        leftMargin=50,
        rightMargin=50,
        topMargin=52,
        bottomMargin=52,
    )

    base = getSampleStyleSheet()
    st = {
        "title": ParagraphStyle(
            "Title", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=23, leading=27, textColor=colors.HexColor("#0F172A")
        ),
        "subtitle": ParagraphStyle(
            "Sub", parent=base["Normal"], fontName="Helvetica", fontSize=11.5, leading=15, textColor=colors.HexColor("#0284C7")
        ),
        "h1": ParagraphStyle(
            "H1", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=14.5, leading=18, textColor=colors.HexColor("#0F172A"), spaceBefore=10, spaceAfter=5
        ),
        "h2": ParagraphStyle(
            "H2", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=colors.HexColor("#0369A1"), spaceBefore=8, spaceAfter=3
        ),
        "body": ParagraphStyle(
            "Body", parent=base["Normal"], fontName="Helvetica", fontSize=9.2, leading=13, textColor=colors.HexColor("#334155"), spaceAfter=5
        ),
        "bullet": ParagraphStyle(
            "Bullet", parent=base["Normal"], fontName="Helvetica", fontSize=9.0, leading=12.8, textColor=colors.HexColor("#334155"), leftIndent=14, spaceAfter=3.5
        ),
        "callout": ParagraphStyle(
            "Callout", parent=base["Normal"], fontName="Helvetica", fontSize=8.8, leading=12.5, textColor=colors.HexColor("#1E293B")
        ),
    }

    story = []

    # ==================== PAGE 1: OVERVIEW & QUICK START ====================
    story.append(Spacer(1, 6))
    story.append(Paragraph("ESP32 WPA2 Security Audit", st["title"]))
    story.append(Spacer(1, 3))
    story.append(Paragraph("Desktop Application User Manual  —  ESP32_WPA2_Audit.exe", st["subtitle"]))
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284C7"), spaceAfter=12))

    story.append(
        _callout(
            "Legal & Ethical Notice — Authorized Testing Only",
            "Use this application strictly on Wi-Fi networks you own or have explicit written authorization to audit. "
            "The ESP32 capture firmware operates in passive, single-BSSID promiscuous mode only (it never transmits frames or sends deauthentication packets).",
            bg_hex="#FFFBEB",
            border_hex="#D97706",
            title_hex="#B45309",
            styles=st,
        )
    )
    story.append(Spacer(1, 10))

    story.append(Paragraph("1. Introduction & What This App Replaces", st["h1"]))
    story.append(
        Paragraph(
            "<b>ESP32_WPA2_Audit.exe</b> is a native Windows desktop interface for the entire <code>esp32-wpa2-audit</code> "
            "repository. Instead of editing Arduino sketches by hand, copying hex frames out of the Serial Monitor, and running "
            "multiple CLI commands (<code>auto_audit.py</code>, <code>wpa_to_hc22000.py</code>, <code>hashcat</code>), the app "
            "unifies all five tools in one clean graphical workflow.",
            st["body"],
        )
    )

    story.append(Paragraph("2. Launching the App & Prerequisites", st["h1"]))
    story.append(
        Paragraph(
            "&bull; <b>Standalone Executable (Recommended):</b> Double-click <code>ESP32_WPA2_Audit.exe</code> in the repository root folder (no Python installation required).",
            st["bullet"],
        )
    )
    story.append(
        Paragraph(
            "&bull; <b>From Python Source:</b> Run <code>pip install -r desktop_app/requirements.txt</code> then <code>python desktop_app/main.py</code>.",
            st["bullet"],
        )
    )
    story.append(Spacer(1, 4))

    prereq_data = [
        ["Component", "Required For", "How the App Uses It"],
        ["ESP32 Dev Board (USB)", "Stage 0 & Stage 1", "Runs PBKDF2 benchmark or passive 2.4 GHz handshake capture"],
        ["Arduino IDE 2.x + ESP32 Core", "ESP32 Firmware tab", "Auto-detects bundled arduino-cli.exe to flash sketches directly"],
        ["Hashcat 6.x + GPU Drivers", "Offline Audit (Stage 3)", "Runs GPU-accelerated -m 22000 dictionary or mask password audit"],
        ["Wordlist (e.g. rockyou.txt)", "Dictionary Mode", "Optional; not needed for Mask mode or Capture-Only mode"],
    ]
    story.append(_styled_table(prereq_data, [140, 120, 252]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("3. End-to-End 4-Stage Workflow", st["h1"]))
    flow_data = [
        ["Stage", "App Tab", "What Happens"],
        ["Stage 0: Benchmark", "ESP32 Firmware & Benchmark", "Flash WPA2_Benchmark.ino to measure real ESP32 PBKDF2 speed (~18 H/s) and prove ESP32 brute-forcing is infeasible."],
        ["Stage 1: Capture", "ESP32 Firmware & Audit Pipeline", "Scan nearby networks, set your authorized TARGET_SSID, flash WPA2_Capture.ino, and capture a matched M1->M2 4-way handshake."],
        ["Stage 2: Convert", "Audit Pipeline / Converter", "Pure-Python parser extracts AP MAC, Client MAC, SSID, ANonce, and MIC to build a hashcat -m 22000 (.hc22000) file."],
        ["Stage 3: Offline Audit", "Audit Pipeline", "Run hashcat on your laptop GPU using a wordlist or mask, then view the clear PASS (Strong) or CRACKED (Weak) verdict."],
    ]
    story.append(_styled_table(flow_data, [95, 130, 287], header_bg="#0284C7"))
    story.append(Spacer(1, 8))

    story.append(
        _callout(
            "Quick Tip: Opening the Technical Report",
            "Click <b>Open Technical Report (PDF)</b> in the bottom-left sidebar at any time to launch the full 23-page illustrated engineering report (<code>REPORT.pdf</code>).",
            bg_hex="#F0F9FF",
            border_hex="#0284C7",
            title_hex="#0369A1",
            styles=st,
        )
    )

    # ==================== PAGE 2: TAB 1 — AUDIT PIPELINE ====================
    story.append(PageBreak())
    story.append(Paragraph("4. Tab 1: Audit Pipeline (Capture -> Convert -> Verdict)", st["h1"]))
    story.append(
        Paragraph(
            "The <b>Audit Pipeline</b> tab automates the entire chain in one click. It listens to your ESP32 over Serial "
            "(or loads an existing <code>.hex</code> capture), verifies a matched <code>M1 -> M2</code> handshake from a single "
            "exchange, converts it to <code>out.hc22000</code>, runs <code>hashcat</code>, and displays the final verdict.",
            st["body"],
        )
    )

    shot1 = _fit_screenshot(shots_dir / "tab1_audit.png", max_w=508, max_h=258)
    if shot1:
        story.append(shot1)
        story.append(Spacer(1, 8))

    story.append(Paragraph("Step-by-Step Instructions", st["h2"]))
    steps_t1 = [
        "<b>1. Choose Input Source:</b> Select <b>Live ESP32 Serial</b> (pick your COM port, click <b>Refresh</b>, set capture timeout in seconds) OR select <b>Existing Frames (.hex)</b> to re-audit a previously saved capture file.",
        "<b>2. Choose Audit Mode:</b> Pick <b>Dictionary (Wordlist)</b> and browse to your wordlist (e.g. <code>rockyou.txt</code>), OR pick <b>Brute-Force Mask</b> (use the <b>8 Digits</b> / <b>9 Digits</b> presets or type a custom mask — the live keyspace &amp; GPU time estimate updates as you type).",
        "<b>3. Optional SSID Override:</b> Leave blank during live capture — the SSID is auto-detected from the ESP32 scan or captured beacon. Enter it manually only if auditing a <code>.hex</code> file that lacks a beacon.",
        "<b>4. Start the Audit:</b> Click <b>Run Full Audit Pipeline</b> (or click <b>Capture &amp; Convert Only</b> to save <code>handshake.hex</code> and <code>out.hc22000</code> without running hashcat). When the console prints <i>Listening...</i>, toggle Wi-Fi OFF/ON once on an authorized device to trigger a clean reconnect.",
        "<b>5. Read the Verdict:</b> All 4 stage pills light up green as each phase completes. <b>STRONG / NOT CRACKED</b> means the password resisted the wordlist/mask; <b>WEAK PASSWORD RECOVERED</b> displays the matched password and elapsed time.",
    ]
    for s in steps_t1:
        story.append(Paragraph(s, st["bullet"]))

    story.append(Spacer(1, 4))
    mask_data = [
        ["Mask Token", "Meaning", "Size", "Example Mask", "Keyspace"],
        ["?d", "Digits (0-9)", "10", "?d?d?d?d?d?d?d?d (8 digits)", "100 million (10^8)"],
        ["?l / ?u", "Lowercase / Uppercase", "26", "?l?l?l?l?l?l (6 lowercase)", "308.9 million (26^6)"],
        ["?s / ?a", "Symbols (33) / All Printable (95)", "33 / 95", "?a?a?a?a?a?a?a?a (8 printable)", "6.63 x 10^15 (infeasible)"],
    ]
    story.append(_styled_table(mask_data, [65, 130, 50, 145, 122]))

    # ==================== PAGE 3: TAB 2 — ESP32 FIRMWARE ====================
    story.append(PageBreak())
    story.append(Paragraph("5. Tab 2: ESP32 Firmware Flasher & Passive Scanner", st["h1"]))
    story.append(
        Paragraph(
            "You never need to open Arduino IDE to edit <code>TARGET_SSID</code> or switch sketches. The <b>ESP32 Firmware</b> "
            "tab injects your configuration directly into the bundled sketches and flashes your board via <code>arduino-cli</code>.",
            st["body"],
        )
    )

    shot2 = _fit_screenshot(shots_dir / "tab2_firmware.png", max_w=508, max_h=305)
    if shot2:
        story.append(shot2)
        story.append(Spacer(1, 8))

    story.append(Paragraph("Recommended 2-Step Capture Setup", st["h2"]))
    steps_t2 = [
        "<b>Step A — Scan-Only Discovery (Optional):</b> Select <b>WPA2_Capture (Stage 1 Sniffer)</b>, leave <b>TARGET_SSID</b> completely blank, choose your COM port and ESP32 Board, and click <b>Compile &amp; Flash to ESP32</b>. Once flashed, the serial reader automatically opens and lists every nearby 2.4 GHz network in the left panel.",
        "<b>Step B — Lock &amp; Flash Your Authorized Network:</b> Click <b>Use SSID</b> next to your own network in the scan list (or type it manually into <b>TARGET_SSID</b>), then click <b>Compile &amp; Flash to ESP32</b> again. The firmware locks to that network's channel and filters strictly by its BSSID.",
        "<b>Running the PBKDF2 Benchmark:</b> Switch the firmware toggle to <b>WPA2_Benchmark (Stage 0 Speed)</b>, optionally change <code>SSID_SALT</code>, and click <b>Compile &amp; Flash to ESP32</b>. When the ESP32 prints its measured <code>guesses/second</code>, the app automatically sends that real number to the <b>Benchmark &amp; Math</b> tab!",
        "<b>Important:</b> Always click <b>Stop Reading Serial</b> (or let the app auto-release the port) before starting a live capture in Tab 1 — Windows allows only one reader on a COM port at a time.",
    ]
    for s in steps_t2:
        story.append(Paragraph(s, st["bullet"]))

    # ==================== PAGE 4: TABS 3 & 4 — CONVERTER + BENCHMARK ====================
    story.append(PageBreak())
    story.append(Paragraph("6. Tab 3: Converter & EAPOL Inspector (.hc22000)", st["h1"]))
    story.append(
        Paragraph(
            "Inspect raw 802.11 captures offline without external dependencies. Click <b>Open .hex File...</b> or paste "
            "<code>FRAME:&lt;hex&gt;</code> lines, then click <b>Parse &amp; Convert to .hc22000</b>. The inspector verifies that "
            "<b>M1</b> (AP -> Client) and <b>M2</b> (Client -> AP) belong to the exact same handshake exchange, displays the SSID, "
            "AP MAC, Client MAC, ANonce, and MIC, and lets you <b>Copy</b> or <b>Save .hc22000</b>.",
            st["body"],
        )
    )

    shot3 = _fit_screenshot(shots_dir / "tab3_converter.png", max_w=508, max_h=245)
    if shot3:
        story.append(shot3)
        story.append(Spacer(1, 10))

    story.append(Paragraph("7. Tab 4: Benchmark & Feasibility Math Calculator", st["h1"]))
    story.append(
        Paragraph(
            "Demonstrates why WPA2's 4096-iteration <b>PBKDF2-HMAC-SHA1</b> makes brute-forcing impossible on an ESP32 yet "
            "exposes short numeric passwords on a GPU. Adjust the <b>ESP32 Speed</b> (auto-filled when you run "
            "<code>WPA2_Benchmark.ino</code>), <b>Laptop GPU Speed</b>, <b>Character Set</b>, and <b>Password Length</b> slider "
            "to inspect real-time exhaust times and security ratings.",
            st["body"],
        )
    )

    shot4 = _fit_screenshot(shots_dir / "tab4_benchmark.png", max_w=508, max_h=250)
    if shot4:
        story.append(shot4)

    # ==================== PAGE 5: SETTINGS, OUTPUT FILES & TROUBLESHOOTING ====================
    story.append(PageBreak())
    story.append(Paragraph("8. Tab 5: Settings & Saved Output Files", st["h1"]))
    story.append(
        Paragraph(
            "On first launch, the app automatically searches for <code>arduino-cli.exe</code> (from Arduino IDE 2.x), "
            "<code>hashcat.exe</code>, and wordlists (such as <code>wordlists/rockyou.txt</code>). Use <b>Auto-Detect Paths</b> "
            "or <b>Browse...</b> to update any path, then click <b>Save Settings</b> (persisted in <code>%APPDATA%\\ESP32_WPA2_Audit\\settings.json</code>).",
            st["body"],
        )
    )

    shot5 = _fit_screenshot(shots_dir / "tab5_settings.png", max_w=508, max_h=215)
    if shot5:
        story.append(shot5)
        story.append(Spacer(1, 8))

    story.append(Paragraph("Generated Output Files (in Captures Output Dir — gitignored by default)", st["h2"]))
    files_data = [
        ["File", "Created By", "Description"],
        ["captures/handshake.hex", "Stage 1 (Live Capture)", "Raw captured 802.11 Beacon + EAPOL frames (one hex frame per line)."],
        ["captures/out.hc22000", "Stage 2 (Converter)", "Standard hashcat -m 22000 WPA*02 hash line with zeroed M2 MIC."],
        ["captures/cracked.txt", "Stage 3 (Hashcat)", "Written only if the password was recovered; stores ap:sta:essid:password."],
    ]
    story.append(_styled_table(files_data, [130, 125, 257]))
    story.append(Spacer(1, 10))

    story.append(Paragraph("9. Troubleshooting Guide", st["h1"]))
    trouble_data = [
        ["Symptom", "Likely Cause", "How to Fix"],
        ["Cannot open COM port", "Arduino Serial Monitor or another tab holds the port.", "Close Arduino IDE Serial Monitor and click 'Stop Reading Serial' in Tab 2."],
        ["No matched M1->M2 pair", "Client rapidly toggled Wi-Fi or didn't finish reconnecting.", "Turn Wi-Fi OFF on the authorized client, wait 5 s, turn ON once cleanly."],
        ["Target SSID not found", "Router is 5 GHz only or out of range.", "ESP32 supports 2.4 GHz Wi-Fi only. Ensure the 2.4 GHz band is enabled."],
        ["hashcat.exe not found", "Hashcat wasn't downloaded or path isn't set.", "Download hashcat 6.x, extract it, and set hashcat.exe in Settings."],
        ["Board keeps resetting", "Weak USB cable or brown-out during Wi-Fi init.", "Use a shorter data-rated USB cable or press the ESP32 EN button once."],
    ]
    story.append(_styled_table(trouble_data, [120, 175, 217], header_bg="#334155"))

    doc.build(story, canvasmaker=ManualCanvas)
    print(f"Manual PDF successfully generated: {output_pdf}")


if __name__ == "__main__":
    build_manual()
