"""Pure-Python 802.11 EAPOL handshake parser and hashcat -m 22000 (.hc22000) builder.

Matches tools/wpa_to_hc22000.py and tools/auto_audit.py behavior while exposing
structured dataclasses for the native desktop UI.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class HandshakeAnalysis:
    total_frames: int = 0
    eapol_count: int = 0
    has_m1: bool = False
    has_m2: bool = False
    has_matched_pair: bool = False
    detected_ssid: str = ""
    ap_mac: str = ""
    client_mac: str = ""
    anonce_hex: str = ""
    mic_hex: str = ""
    hc22000_line: str = ""
    error: str = ""


def parse_hex_lines(text: str) -> tuple[list[bytes], list[str]]:
    """Accept raw hex lines or 'FRAME:<hex>' serial lines, ignoring comments and blanks."""
    frames: list[bytes] = []
    raw_lines: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("FRAME:"):
            line = line[6:].strip()
        if len(line) % 2:
            line = line[:-1]
        if not line:
            continue
        try:
            frames.append(bytes.fromhex(line))
            raw_lines.append(line)
        except ValueError:
            continue
    return frames, raw_lines


def read_frames_file(path: str) -> tuple[list[bytes], list[str]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_hex_lines(fh.read())


def get_eapol(fr: bytes) -> Optional[tuple[bytes, bytes, bytes, bytes]]:
    if len(fr) < 24:
        return None
    ftype = (fr[0] >> 2) & 0x3
    fsub = (fr[0] >> 4) & 0xF
    if ftype != 2:
        return None
    hdr = 24 + (2 if (fsub & 0x08) else 0)
    if len(fr) < hdr + 8:
        return None
    llc = fr[hdr : hdr + 8]
    if llc[0] != 0xAA or llc[1] != 0xAA or llc[2] != 0x03:
        return None
    if (llc[6] << 8 | llc[7]) != 0x888E:
        return None
    return fr[4:10], fr[10:16], fr[16:22], fr[hdr + 8 :]


def parse_key(eapol: bytes) -> Optional[dict]:
    if len(eapol) < 4:
        return None
    length = (eapol[2] << 8) | eapol[3]
    total = eapol[: 4 + length]
    body = total[4:]
    if len(body) < 95:
        return None
    keyinfo = (body[1] << 8) | body[2]
    return {
        "keyinfo": keyinfo,
        "nonce": body[13:45],
        "mic": body[77:93],
        "total": total,
        "mic_off_in_total": 4 + 77,
        "mic_set": bool(keyinfo & 0x0100),
        "ack": bool(keyinfo & 0x0080),
    }


def parsed_messages(frames: list[bytes]) -> list[dict]:
    msgs: list[dict] = []
    for fr in frames:
        got = get_eapol(fr)
        if not got:
            continue
        a1, a2, _a3, eapol = got
        k = parse_key(eapol)
        if k:
            k["a1"], k["a2"] = a1, a2
            msgs.append(k)
    return msgs


def ordered_pair(msgs: list[dict]) -> tuple[Optional[dict], Optional[dict]]:
    pending_m1 = None
    for m in msgs:
        if m["ack"] and not m["mic_set"]:
            pending_m1 = m
        elif m["mic_set"] and not m["ack"] and pending_m1 is not None:
            if m["a1"] == pending_m1["a2"] and m["a2"] == pending_m1["a1"]:
                return pending_m1, m
    return None, None


def extract_ssid(frames: list[bytes]) -> Optional[str]:
    for fr in frames:
        if len(fr) < 38:
            continue
        ftype = (fr[0] >> 2) & 0x3
        fsub = (fr[0] >> 4) & 0xF
        if ftype != 0 or fsub not in (8, 5):
            continue
        pos = 24 + 12
        if pos + 2 > len(fr) or fr[pos] != 0x00:
            continue
        ln = fr[pos + 1]
        ssid = fr[pos + 2 : pos + 2 + ln]
        if ssid and all(32 <= b < 127 for b in ssid):
            return ssid.decode("ascii")
    return None


def _fmt_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def analyze_frames(frames: list[bytes], ssid_override: str = "") -> HandshakeAnalysis:
    msgs = parsed_messages(frames)
    has_m1 = any(m["ack"] and not m["mic_set"] for m in msgs)
    has_m2 = any(m["mic_set"] and not m["ack"] for m in msgs)
    detected_ssid = extract_ssid(frames) or ""
    ssid = ssid_override.strip() or detected_ssid

    m1, m2 = ordered_pair(msgs)
    result = HandshakeAnalysis(
        total_frames=len(frames),
        eapol_count=len(msgs),
        has_m1=has_m1,
        has_m2=has_m2,
        has_matched_pair=bool(m1 and m2),
        detected_ssid=detected_ssid,
    )

    if not m1 or not m2:
        result.error = (
            f"No matched M1->M2 pair from one handshake "
            f"({len(msgs)} EAPOL msgs; M1={has_m1}, M2={has_m2})."
        )
        return result

    mac_ap = m2["a1"]
    mac_cl = m2["a2"]
    anonce = m1["nonce"]
    mic = m2["mic"]

    result.ap_mac = _fmt_mac(mac_ap)
    result.client_mac = _fmt_mac(mac_cl)
    result.anonce_hex = anonce.hex()
    result.mic_hex = mic.hex()

    if not ssid:
        result.error = "Matched M1->M2 found, but no SSID beacon was captured. Enter SSID manually."
        return result

    eapol_zeroed = bytearray(m2["total"])
    off = m2["mic_off_in_total"]
    for i in range(16):
        eapol_zeroed[off + i] = 0

    result.hc22000_line = (
        f"WPA*02*{mic.hex()}*{mac_ap.hex()}*{mac_cl.hex()}*"
        f"{ssid.encode('utf-8').hex()}*{anonce.hex()}*{bytes(eapol_zeroed).hex()}*00"
    )
    return result
