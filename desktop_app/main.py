#!/usr/bin/env python3
"""Entry point for the ESP32 WPA2 Security Audit native Windows desktop app."""

from __future__ import annotations

import os
import sys

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from ui.main_window import WPA2AuditDesktopApp


def main() -> None:
    app = WPA2AuditDesktopApp()
    app.mainloop()


if __name__ == "__main__":
    main()
