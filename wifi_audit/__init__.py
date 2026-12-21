"""wifi-audit-tool: scoped Wi-Fi security auditing for AUTHORIZED engagements.

Public API: scan parsing, wordlist building, and the WPA2 key check. The command
line lives in `cli` and is not re-exported here, so the library stands alone.
"""
from __future__ import annotations

__version__ = "0.1.0"

from .scan import AP, parse_scan
from .wordlist import WordlistSpec, build
from .wpa import is_valid_key

__all__ = ["__version__", "AP", "parse_scan", "WordlistSpec", "build", "is_valid_key"]
