"""Generators for router DEFAULT-KEY formats, for hardening audits.

Many routers ship a factory Wi-Fi key that follows a fixed *format* rather than a
dictionary word. Testing these proves whether a client ever changed the factory
key. Covers:

  * N-digit numeric keys  (TP-Link, Tenda, many Chinese / ISP routers)
  * keys derived from the BSSID/MAC  (some D-Link, Huawei, budget brands)
  * uppercase-hex-style factory keys

NUMERIC KEYS ARE HUGE: all 8-digit numbers = 100 million lines (~1 GB on disk).
Stream them to aircrack-ng instead of a file where possible, or narrow with a
prefix. Use only against networks you are authorized to test.
"""
from __future__ import annotations

from typing import Iterator


def numeric_keys(length: int = 8, prefix: str = "") -> Iterator[str]:
    """Yield every numeric key of `length` digits, optionally fixing a prefix.

    e.g. numeric_keys(8) -> 00000000 .. 99999999  (100M items; stream, don't store)
         numeric_keys(8, prefix="98") -> 98000000 .. 98999999  (1M items)
    """
    if not (8 <= length <= 63):
        return  # WPA2 keys must be 8-63 chars
    if not prefix.isdigit() and prefix != "":
        return
    remaining = length - len(prefix)
    if remaining < 0:
        return
    for n in range(10 ** remaining):
        yield prefix + str(n).zfill(remaining)


def mac_based(bssid: str) -> list[str]:
    """Candidate keys derived from a BSSID/MAC, as some routers set defaults.

    Patterns seen in the wild: last 8 hex digits of the MAC (upper/lower), the
    full MAC without separators, and those padded to a valid length.
    """
    hexd = bssid.replace(":", "").replace("-", "").strip()
    if len(hexd) < 8 or not all(c in "0123456789abcdefABCDEF" for c in hexd):
        return []
    last8 = hexd[-8:]
    full = hexd[-12:] if len(hexd) >= 12 else hexd
    raw = {
        last8.lower(), last8.upper(),
        full.lower(), full.upper(),
        ("0x" + last8).lower(),
    }
    return [k for k in raw if 8 <= len(k) <= 63]


def hex_style(count: int = 0) -> list[str]:
    """A few common uppercase-hex-looking factory key shapes (not exhaustive).

    These are illustrative static patterns only; MAC-derived keys above are the
    reliable path when you have the target BSSID.
    """
    samples = [
        "ABCD1234", "A1B2C3D4", "12AB34CD", "DEADBEEF", "0A1B2C3D",
        "FFFFFFFF", "00112233", "ABCDEF12", "1234ABCD", "CAFEBABE",
    ]
    return samples if count <= 0 else samples[:count]
