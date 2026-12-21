"""Read airodump-ng CSV scans into AP records."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

__all__ = ["AP", "parse_scan"]

# airodump-ng CSV layout: the AP table starts after a "BSSID" header row and
# ends where the client table ("Station MAC") begins.
_AP_HEADER = "BSSID"
_CLIENT_HEADER = "Station MAC"
_CHANNEL_COL = 3
_PRIVACY_COL = 5
_POWER_COL = 8
_ESSID_COL = 13
_MIN_COLS = 14


@dataclass(frozen=True)
class AP:
    """One access point seen in a scan."""

    bssid: str
    channel: str
    power: str
    privacy: str
    essid: str


def _ap_from_row(cells: list[str]) -> AP | None:
    """Build an AP from a CSV row, or None if the row is not an AP line."""
    if len(cells) < _MIN_COLS or ":" not in cells[0]:
        return None
    return AP(
        bssid=cells[0],
        channel=cells[_CHANNEL_COL],
        privacy=cells[_PRIVACY_COL],
        power=cells[_POWER_COL],
        essid=cells[_ESSID_COL] or "<hidden>",
    )


def parse_scan(path: str | Path) -> list[AP]:
    """Return the access points in an airodump-ng CSV, stopping at the client
    section. Raises FileNotFoundError if the scan file is not there yet."""
    aps: list[AP] = []
    with Path(path).open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.reader(handle):
            cells = [cell.strip() for cell in row]
            if not cells or not cells[0] or cells[0] == _AP_HEADER:
                continue
            if cells[0] == _CLIENT_HEADER:
                break
            if (ap := _ap_from_row(cells)) is not None:
                aps.append(ap)
    return aps
