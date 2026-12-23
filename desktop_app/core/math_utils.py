"""Keyspace math and PBKDF2-HMAC-SHA1 feasibility duration formatting."""

from __future__ import annotations

MASK_CHARSETS = {
    "d": 10,  # digits 0-9
    "l": 26,  # lowercase a-z
    "u": 26,  # uppercase A-Z
    "s": 33,  # printable symbols
    "a": 95,  # all printable ASCII
    "h": 16,  # hex lower
    "H": 16,  # hex upper
}

CHARSET_PRESETS = {
    "Digits only (0-9, 10)": 10,
    "Lowercase letters (a-z, 26)": 26,
    "Lowercase + Digits (36)": 36,
    "Alphanumeric (a-zA-Z0-9, 62)": 62,
    "All printable ASCII (95)": 95,
}


def compute_mask_keyspace(mask: str) -> int:
    """Compute exact keyspace size of a hashcat mask string like '?d?d?d?d?d?d?d?d'."""
    if not mask:
        return 0
    total = 1
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            tok = mask[i + 1]
            if tok == "?":
                i += 2
                continue
            total *= MASK_CHARSETS.get(tok, 1)
            i += 2
        else:
            i += 1
    return total


def format_big_number(n: float) -> str:
    if n < 1_000:
        return f"{int(n):,}"
    if n < 1_000_000:
        return f"{n / 1e3:.2f} thousand"
    if n < 1_000_000_000:
        return f"{n / 1e6:.2f} million"
    if n < 1_000_000_000_000:
        return f"{n / 1e9:.2f} billion"
    return f"{n:.2e}"


def format_duration(seconds: float) -> str:
    if seconds <= 0:
        return "0 s"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} sec"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    days = seconds / 86400
    if days < 365.25:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1e3:.1f}K years"
    if years < 1_000_000_000:
        return f"{years / 1e6:.1f}M years"
    return f"{years:.2e} years"


def rate_security(gpu_seconds: float) -> tuple[str, str]:
    """Return (label, hex_color) for password strength at GPU audit speed."""
    if gpu_seconds < 3600:
        return ("CRITICAL — Crackable in minutes on a laptop GPU", "#EF4444")
    if gpu_seconds < 86400 * 30:
        return ("WEAK — Vulnerable to targeted offline GPU audit", "#F59E0B")
    if gpu_seconds < 86400 * 365.25 * 50:
        return ("MODERATE — Resistant to single GPU, weak vs clusters", "#38BDF8")
    return ("STRONG — Infeasible to brute force (geological timescale)", "#10B981")
