"""WPA2 pre-shared-key constraints, in one place so no module hardcodes them."""
from __future__ import annotations

__all__ = ["WPA2_MIN_LEN", "WPA2_MAX_LEN", "is_valid_key"]

WPA2_MIN_LEN = 8
WPA2_MAX_LEN = 63


def is_valid_key(word: str) -> bool:
    """True if a string could be a WPA2 passphrase; keys outside 8-63 chars
    cannot be set, so shorter/longer candidates are never worth testing."""
    return WPA2_MIN_LEN <= len(word) <= WPA2_MAX_LEN
