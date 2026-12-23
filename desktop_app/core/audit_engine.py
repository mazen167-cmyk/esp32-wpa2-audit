"""Hardware serial capture, firmware flashing via arduino-cli, and hashcat runner."""

from __future__ import annotations

import gzip
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import serial
import serial.tools.list_ports

from .wpa_parser import HandshakeAnalysis, analyze_frames, read_frames_file

ESP32_BOARDS = [
    ("ESP32 Dev Module", "esp32:esp32:esp32"),
    ("ESP32-S3 Dev Module", "esp32:esp32:esp32s3"),
    ("ESP32-S2 Dev Module", "esp32:esp32:esp32s2"),
    ("ESP32-C3 Dev Module", "esp32:esp32:esp32c3"),
    ("DOIT ESP32 DEVKIT V1", "esp32:esp32:esp32doit-devkit-v1"),
    ("NodeMCU-32S", "esp32:esp32:nodemcu-32s"),
]


@dataclass
class PortInfo:
    device: str
    description: str
    hwid: str

    @property
    def label(self) -> str:
        desc = self.description or "Serial Port"
        return desc if self.device in desc else f"{self.device} - {desc}"


@dataclass
class ScannedNetwork:
    channel: int
    rssi: int
    bssid: str
    ssid: str


@dataclass
class AuditVerdict:
    ssid: str
    status: str  # "cracked", "exhausted", "captured_only", "error", "cancelled"
    password: Optional[str] = None
    elapsed_sec: float = 0.0
    hex_path: str = ""
    hc22000_path: str = ""
    detail: str = ""
    analysis: Optional[HandshakeAnalysis] = None


def list_serial_ports() -> list[PortInfo]:
    ports = []
    for p in sorted(serial.tools.list_ports.comports(), key=lambda x: x.device):
        ports.append(PortInfo(device=p.device, description=p.description or "", hwid=p.hwid or ""))
    return ports


def resolve_firmware_path(sketch_folder: str, filename: str) -> Optional[Path]:
    """Locate bundled firmware .ino from PyInstaller _MEIPASS or repository firmware/ folder."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "firmware" / sketch_folder / filename)  # type: ignore[attr-defined]
    here = Path(__file__).resolve()
    candidates.extend([
        here.parent.parent.parent / "firmware" / sketch_folder / filename,
        Path.cwd() / "firmware" / sketch_folder / filename,
    ])
    for c in candidates:
        if c.is_file():
            return c
    return None


def resolve_report_pdf() -> Optional[Path]:
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "REPORT.pdf")
    here = Path(__file__).resolve()
    candidates.extend([
        here.parent.parent.parent / "REPORT.pdf",
        Path.cwd() / "REPORT.pdf",
    ])
    for c in candidates:
        if c.is_file():
            return c
    return None


def _escape_c_string(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def prepare_capture_sketch(target_ssid: str) -> str:
    src = resolve_firmware_path("WPA2_Capture", "WPA2_Capture.ino")
    if not src:
        raise FileNotFoundError("firmware/WPA2_Capture/WPA2_Capture.ino not found.")
    code = src.read_text(encoding="utf-8")
    escaped = _escape_c_string(target_ssid.strip())
    return re.sub(
        r'#define\s+TARGET_SSID\s+"[^"]*"',
        f'#define TARGET_SSID "{escaped}"',
        code,
        count=1,
    )


def prepare_benchmark_sketch(ssid_salt: str) -> str:
    src = resolve_firmware_path("WPA2_Benchmark", "WPA2_Benchmark.ino")
    if not src:
        raise FileNotFoundError("firmware/WPA2_Benchmark/WPA2_Benchmark.ino not found.")
    code = src.read_text(encoding="utf-8")
    escaped = _escape_c_string(ssid_salt.strip() or "MyHomeNetwork")
    return re.sub(
        r'SSID_SALT\s*=\s*"[^"]*"',
        f'SSID_SALT = "{escaped}"',
        code,
        count=1,
    )


def _hidden_popen_kwargs() -> dict:
    kw: dict = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "bufsize": 1,
    }
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kw


_SCAN_LINE_RE = re.compile(
    r"^\s*(\d+)\s+(-?\d+)\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*(.*)$"
)
_BENCH_RATE_RE = re.compile(r"->\s*([0-9]+(?:\.[0-9]+)?)\s*guesses/second", re.IGNORECASE)


def parse_scan_line(line: str) -> Optional[ScannedNetwork]:
    m = _SCAN_LINE_RE.match(line)
    if not m:
        return None
    return ScannedNetwork(
        channel=int(m.group(1)),
        rssi=int(m.group(2)),
        bssid=m.group(3).upper(),
        ssid=m.group(4).strip() or "<hidden>",
    )


def parse_benchmark_rate(line: str) -> Optional[float]:
    m = _BENCH_RATE_RE.search(line)
    if not m:
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


class FirmwareFlasher:
    """Flashes WPA2_Benchmark or WPA2_Capture to an ESP32 via arduino-cli."""

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None
        self._cancelled = False

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def cancel(self) -> None:
        self._cancelled = True
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def flash_sketch(
        self,
        arduino_cli: str,
        sketch_name: str,
        sketch_code: str,
        port: str,
        fqbn: str,
        on_log: Callable[[str], None],
        on_done: Callable[[bool, str], None],
    ) -> None:
        if self.is_running:
            on_done(False, "A firmware upload is already running.")
            return
        self._cancelled = False
        self._thread = threading.Thread(
            target=self._worker,
            args=(arduino_cli, sketch_name, sketch_code, port, fqbn, on_log, on_done),
            daemon=True,
        )
        self._thread.start()

    def _worker(
        self,
        arduino_cli: str,
        sketch_name: str,
        sketch_code: str,
        port: str,
        fqbn: str,
        on_log: Callable[[str], None],
        on_done: Callable[[bool, str], None],
    ) -> None:
        if not arduino_cli or not os.path.isfile(arduino_cli):
            on_done(False, "arduino-cli.exe not found. Configure its path in Settings.")
            return
        if not port:
            on_done(False, "No COM port selected.")
            return

        try:
            with tempfile.TemporaryDirectory(prefix="wpa2_flash_") as tmpdir:
                sk_dir = os.path.join(tmpdir, sketch_name)
                os.makedirs(sk_dir, exist_ok=True)
                ino_path = os.path.join(sk_dir, f"{sketch_name}.ino")
                with open(ino_path, "w", encoding="utf-8") as fh:
                    fh.write(sketch_code)

                cmd = [
                    arduino_cli,
                    "compile",
                    "--upload",
                    "-p",
                    port,
                    "--fqbn",
                    fqbn,
                    sk_dir,
                ]
                on_log(f"> {' '.join(cmd)}\n")
                self._proc = subprocess.Popen(cmd, **_hidden_popen_kwargs())
                assert self._proc.stdout is not None
                for line in self._proc.stdout:
                    on_log(line)
                rc = self._proc.wait()
                self._proc = None

                if self._cancelled:
                    on_done(False, "Upload cancelled.")
                elif rc == 0:
                    on_done(True, f"Uploaded {sketch_name}.ino to {port} successfully!")
                else:
                    on_done(False, f"arduino-cli exited with code {rc}.")
        except Exception as exc:
            self._proc = None
            on_done(False, f"Upload error: {exc}")


class SerialReaderTask:
    """Streams ESP32 serial lines (used for Wi-Fi scan table & WPA2_Benchmark live output)."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._ser: Optional[serial.Serial] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        self._stop.set()
        ser = self._ser
        if ser is not None:
            try:
                ser.close()
            except serial.SerialException:
                pass
            self._ser = None

    def start(
        self,
        port: str,
        baud: int,
        reset_board: bool,
        on_line: Callable[[str], None],
        on_network: Callable[[ScannedNetwork], None],
        on_bench_rate: Callable[[float], None],
        on_closed: Callable[[str], None],
    ) -> tuple[bool, str]:
        self.stop()
        if not port:
            return False, "No COM port selected."
        try:
            ser = serial.Serial()
            ser.port = port
            ser.baudrate = baud
            ser.timeout = 0.15
            ser.dtr = False
            ser.rts = False
            ser.open()
            if reset_board:
                ser.rts = True
                time.sleep(0.1)
                ser.rts = False
                time.sleep(0.15)
        except serial.SerialException as exc:
            return False, f"Cannot open {port}: {exc}"

        self._ser = ser
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop,
            args=(on_line, on_network, on_bench_rate, on_closed),
            daemon=True,
        )
        self._thread.start()
        return True, f"Listening on {port} @ {baud} baud"

    def _loop(
        self,
        on_line: Callable[[str], None],
        on_network: Callable[[ScannedNetwork], None],
        on_bench_rate: Callable[[float], None],
        on_closed: Callable[[str], None],
    ) -> None:
        buf = ""
        reason = ""
        while not self._stop.is_set():
            ser = self._ser
            if ser is None or not ser.is_open:
                break
            try:
                raw = ser.read(ser.in_waiting or 1)
                if not raw:
                    continue
                buf += raw.decode("ascii", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    clean = line.rstrip("\r")
                    on_line(clean + "\n")
                    net = parse_scan_line(clean)
                    if net:
                        on_network(net)
                    rate = parse_benchmark_rate(clean)
                    if rate is not None:
                        on_bench_rate(rate)
            except serial.SerialException as exc:
                reason = f"Serial disconnected: {exc}"
                break
            except Exception as exc:
                reason = f"Serial error: {exc}"
                break

        self.stop()
        if reason:
            on_closed(reason)


class AuditPipelineRunner:
    """Runs the complete Stage 1 -> Stage 2 -> Stage 3 -> Verdict pipeline asynchronously."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._proc: Optional[subprocess.Popen] = None
        self._ser: Optional[serial.Serial] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def cancel(self) -> None:
        self._stop.set()
        if self._ser is not None:
            try:
                self._ser.close()
            except serial.SerialException:
                pass
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
            except OSError:
                pass

    def start(
        self,
        *,
        mode: str,  # "live" or "file"
        port: str,
        baud: int,
        timeout_sec: int,
        frames_file: str,
        ssid_override: str,
        attack_mode: str,  # "wordlist", "mask", or "capture_only"
        wordlist_path: str,
        mask_pattern: str,
        hashcat_path: str,
        out_dir: str,
        on_log: Callable[[str], None],
        on_stage: Callable[[str, str], None],
        on_capture_progress: Callable[[int, bool, bool, bool], None],
        on_done: Callable[[AuditVerdict], None],
    ) -> None:
        if self.is_running:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            kwargs=dict(
                mode=mode,
                port=port,
                baud=baud,
                timeout_sec=timeout_sec,
                frames_file=frames_file,
                ssid_override=ssid_override,
                attack_mode=attack_mode,
                wordlist_path=wordlist_path,
                mask_pattern=mask_pattern,
                hashcat_path=hashcat_path,
                out_dir=out_dir,
                on_log=on_log,
                on_stage=on_stage,
                on_capture_progress=on_capture_progress,
                on_done=on_done,
            ),
            daemon=True,
        )
        self._thread.start()

    def _run(
        self,
        *,
        mode: str,
        port: str,
        baud: int,
        timeout_sec: int,
        frames_file: str,
        ssid_override: str,
        attack_mode: str,
        wordlist_path: str,
        mask_pattern: str,
        hashcat_path: str,
        out_dir: str,
        on_log: Callable[[str], None],
        on_stage: Callable[[str, str], None],
        on_capture_progress: Callable[[int, bool, bool, bool], None],
        on_done: Callable[[AuditVerdict], None],
    ) -> None:
        os.makedirs(out_dir or "captures", exist_ok=True)
        hex_path = os.path.join(out_dir or "captures", "handshake.hex")
        hc_path = os.path.join(out_dir or "captures", "out.hc22000")
        cracked_path = os.path.join(out_dir or "captures", "cracked.txt")

        frames: list[bytes] = []
        raw_lines: list[str] = []
        detected_ssid = ""

        # ---------------- STAGE 1: CAPTURE / LOAD ---------------- #
        if mode == "live":
            on_stage("capture", "active")
            if not port:
                on_done(AuditVerdict(ssid="", status="error", detail="No COM port selected."))
                return
            on_log(f"[capture] Opening {port} @ {baud} baud...\n")
            try:
                ser = serial.Serial()
                ser.port = port
                ser.baudrate = baud
                ser.timeout = 0.25
                ser.dtr = False
                ser.rts = False
                ser.open()
                ser.rts = True
                time.sleep(0.1)
                ser.rts = False
                time.sleep(0.2)
            except serial.SerialException as exc:
                on_done(AuditVerdict(ssid="", status="error", detail=f"Cannot open {port}: {exc}"))
                return

            self._ser = ser
            on_log(
                f"[capture] Listening up to {timeout_sec}s for matched M1->M2 handshake "
                f"(have an authorized client reconnect)...\n"
            )
            deadline = time.time() + max(5, timeout_sec)
            last_status = ""
            buf = ""
            try:
                while time.time() < deadline and not self._stop.is_set():
                    raw = ser.read(ser.in_waiting or 1)
                    if not raw:
                        continue
                    buf += raw.decode("ascii", errors="ignore")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        clean = line.strip()
                        if not clean:
                            continue
                        if clean.startswith("FRAME:"):
                            hexs = clean[6:].strip()
                            if len(hexs) % 2:
                                hexs = hexs[:-1]
                            try:
                                frames.append(bytes.fromhex(hexs))
                                raw_lines.append(hexs)
                            except ValueError:
                                continue
                            ana = analyze_frames(frames, ssid_override or detected_ssid)
                            on_capture_progress(
                                len(frames), ana.has_m1, ana.has_m2, ana.has_matched_pair
                            )
                            tags = ("M1 " if ana.has_m1 else "") + ("M2 " if ana.has_m2 else "")
                            on_log(f"[capture] frames={len(frames)} {tags}\n")
                            if ana.has_matched_pair:
                                on_log("[capture] Complete matched M1->M2 handshake captured!\n")
                                break
                            continue

                        if "Target '" in clean and "' on channel" in clean:
                            try:
                                detected_ssid = clean.split("Target '", 1)[1].split("' on channel", 1)[0]
                            except IndexError:
                                pass
                        if clean != last_status:
                            on_log(f"[esp32] {clean}\n")
                            last_status = clean
                    if frames and analyze_frames(frames).has_matched_pair:
                        break
            finally:
                try:
                    ser.close()
                except serial.SerialException:
                    pass
                self._ser = None

            if self._stop.is_set():
                on_done(AuditVerdict(ssid=detected_ssid, status="cancelled", detail="Capture cancelled."))
                return

            if not frames:
                on_done(
                    AuditVerdict(
                        ssid=detected_ssid,
                        status="error",
                        detail="No frames captured before timeout. Ensure WPA2_Capture is flashed with TARGET_SSID set.",
                    )
                )
                return

            with open(hex_path, "w", encoding="utf-8") as fh:
                fh.write("# captured by ESP32 WPA2 Security Audit Desktop App\n")
                for h in raw_lines:
                    fh.write(h + "\n")
            on_log(f"[save] Saved {len(raw_lines)} frames -> {hex_path}\n")
            on_stage("capture", "done")
        else:
            on_stage("capture", "active")
            if not frames_file or not os.path.isfile(frames_file):
                on_done(AuditVerdict(ssid="", status="error", detail="Select a valid frames .hex file."))
                return
            hex_path = frames_file
            frames, raw_lines = read_frames_file(hex_path)
            ana_pre = analyze_frames(frames, ssid_override)
            on_capture_progress(len(frames), ana_pre.has_m1, ana_pre.has_m2, ana_pre.has_matched_pair)
            on_log(f"[load] Loaded {len(frames)} frames from {hex_path}\n")
            on_stage("capture", "done")

        # ---------------- STAGE 2: CONVERT TO HC22000 ---------------- #
        on_stage("convert", "active")
        ssid = ssid_override.strip() or detected_ssid
        analysis = analyze_frames(frames, ssid)
        final_ssid = ssid or analysis.detected_ssid

        if not analysis.hc22000_line:
            on_stage("convert", "error")
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="error",
                    hex_path=hex_path,
                    detail=analysis.error or "Failed to build .hc22000 hash line.",
                    analysis=analysis,
                )
            )
            return

        with open(hc_path, "w", encoding="utf-8") as fh:
            fh.write(analysis.hc22000_line + "\n")

        on_log(f"[convert] Built .hc22000 for SSID '{final_ssid}' -> {hc_path}\n")
        on_log(f"          AP MAC={analysis.ap_mac}  Client={analysis.client_mac}\n")
        on_stage("convert", "done")

        if attack_mode == "capture_only":
            on_stage("verdict", "done")
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="captured_only",
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail="Handshake captured and converted to .hc22000 successfully.",
                    analysis=analysis,
                )
            )
            return

        # ---------------- STAGE 3: HASHCAT OFFLINE AUDIT ---------------- #
        on_stage("crack", "active")
        if not hashcat_path or not os.path.isfile(hashcat_path):
            on_stage("crack", "error")
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="error",
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail="hashcat.exe not found. Configure hashcat path in Settings (your .hc22000 file was still saved!).",
                    analysis=analysis,
                )
            )
            return

        hc_abs = os.path.abspath(hashcat_path)
        hc_cwd = os.path.dirname(hc_abs)
        hcfile_abs = os.path.abspath(hc_path)
        cracked_abs = os.path.abspath(cracked_path)
        if os.path.exists(cracked_abs):
            try:
                os.remove(cracked_abs)
            except OSError:
                pass

        cmd = [hc_abs, "-m", "22000", "-w", "3", "--potfile-disable", "-o", cracked_abs]
        if attack_mode == "mask":
            if not mask_pattern.strip():
                on_stage("crack", "error")
                on_done(AuditVerdict(ssid=final_ssid, status="error", detail="Mask pattern is empty."))
                return
            cmd.extend(["-a", "3", hcfile_abs, mask_pattern.strip()])
        else:
            if not wordlist_path or not os.path.isfile(wordlist_path):
                on_stage("crack", "error")
                on_done(
                    AuditVerdict(
                        ssid=final_ssid,
                        status="error",
                        hex_path=hex_path,
                        hc22000_path=hc_path,
                        detail=f"Wordlist not found: {wordlist_path or '(not set)'}",
                        analysis=analysis,
                    )
                )
                return
            wl_to_use = os.path.abspath(wordlist_path)
            if wl_to_use.lower().endswith(".gz"):
                extracted = wl_to_use[:-3]
                if not os.path.isfile(extracted) or os.path.getsize(extracted) == 0:
                    on_log(
                        f"[wordlist] One-time extraction: {os.path.basename(wl_to_use)} -> "
                        f"{os.path.basename(extracted)} ...\n"
                    )
                    tmp_out = extracted + ".part"
                    try:
                        with gzip.open(wl_to_use, "rb") as f_in, open(tmp_out, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out, length=1024 * 1024)
                        os.replace(tmp_out, extracted)
                        on_log(
                            f"[wordlist] Extracted {os.path.getsize(extracted) / (1024 * 1024):.1f} MB -> {extracted}\n"
                        )
                    except Exception as exc:
                        if os.path.exists(tmp_out):
                            try:
                                os.remove(tmp_out)
                            except OSError:
                                pass
                        on_stage("crack", "error")
                        on_done(
                            AuditVerdict(
                                ssid=final_ssid,
                                status="error",
                                hex_path=hex_path,
                                hc22000_path=hc_path,
                                detail=f"Failed to extract {os.path.basename(wl_to_use)}: {exc}",
                                analysis=analysis,
                            )
                        )
                        return
                wl_to_use = extracted
            cmd.extend(["-a", "0", hcfile_abs, wl_to_use])

        on_log(f"[crack] {' '.join(cmd)}\n")
        t0 = time.time()
        try:
            self._proc = subprocess.Popen(cmd, cwd=hc_cwd, **_hidden_popen_kwargs())
            assert self._proc.stdout is not None
            for line in self._proc.stdout:
                on_log(line)
            rc = self._proc.wait()
            self._proc = None
        except Exception as exc:
            self._proc = None
            on_stage("crack", "error")
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="error",
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail=f"Failed to launch hashcat: {exc}",
                    analysis=analysis,
                )
            )
            return

        elapsed = time.time() - t0
        if self._stop.is_set():
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="cancelled",
                    elapsed_sec=elapsed,
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail="Audit cancelled by user.",
                    analysis=analysis,
                )
            )
            return

        password = None
        if os.path.exists(cracked_abs):
            with open(cracked_abs, encoding="utf-8", errors="replace") as fh:
                first = fh.readline().rstrip("\r\n")
            if ":" in first:
                password = first.rsplit(":", 1)[-1]

        on_stage("crack", "done")
        on_stage("verdict", "done")

        if password is not None:
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="cracked",
                    password=password,
                    elapsed_sec=elapsed,
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail="Weak password recovered from audit list/mask. Recommend switching to a long random passphrase.",
                    analysis=analysis,
                )
            )
        elif rc == 1:
            space = "mask keyspace" if attack_mode == "mask" else "wordlist"
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="exhausted",
                    elapsed_sec=elapsed,
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail=f"Password NOT found ({space} exhausted) — strong indicator of a resilient passphrase.",
                    analysis=analysis,
                )
            )
        else:
            on_stage("crack", "error")
            on_done(
                AuditVerdict(
                    ssid=final_ssid,
                    status="error",
                    elapsed_sec=elapsed,
                    hex_path=hex_path,
                    hc22000_path=hc_path,
                    detail=f"hashcat exited with code {rc}. Check console log above.",
                    analysis=analysis,
                )
            )
