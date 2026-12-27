"""Read airodump-ng CSV scans into AP records."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

__all__ = ["AP", "Client", "parse_scan", "parse_clients", "client_for",
           "is_sae_only"]

# airodump-ng CSV layout: the AP table starts after a "BSSID" header row and
# ends where the client table ("Station MAC") begins.
_AP_HEADER = "BSSID"
_CLIENT_HEADER = "Station MAC"
_CHANNEL_COL = 3
_PRIVACY_COL = 5
_POWER_COL = 8
_ESSID_COL = 13
_MIN_COLS = 14

# Client (station) table columns: station MAC, and the BSSID it is associated
# with (or "(not associated)").
_CLIENT_STATION_COL = 0
_CLIENT_BSSID_COL = 5
_CLIENT_MIN_COLS = 6
_NOT_ASSOCIATED = "(not associated)"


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


@dataclass(frozen=True)
class Client:
    """One station (client) seen in a scan, and the AP it is associated with."""

    station: str
    bssid: str   # associated AP BSSID, or "(not associated)"


def parse_clients(path: str | Path) -> list[Client]:
    """Return the associated stations in an airodump-ng CSV (the table after the
    "Station MAC" header). Unassociated stations are kept too, with bssid set to
    "(not associated)". Raises FileNotFoundError if the file is not there yet."""
    clients: list[Client] = []
    in_clients = False
    with Path(path).open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.reader(handle):
            cells = [cell.strip() for cell in row]
            if not cells or not cells[0]:
                continue
            if cells[0] == _CLIENT_HEADER:
                in_clients = True
                continue
            if in_clients and len(cells) > _CLIENT_BSSID_COL and ":" in cells[0]:
                clients.append(Client(station=cells[_CLIENT_STATION_COL],
                                      bssid=cells[_CLIENT_BSSID_COL]))
    return clients


def client_for(clients: list[Client], bssid: str) -> str | None:
    """A station MAC associated with `bssid`, or None. A targeted deauth of an
    associated client forces a handshake faster than a broadcast deauth."""
    needle = bssid.lower()
    for client in clients:
        if client.bssid.lower() == needle and client.bssid != _NOT_ASSOCIATED:
            return client.station
    return None


def is_sae_only(ap: AP) -> bool:
    """True if the AP is WPA3/SAE-only, which this tool cannot crack: SAE resists
    offline dictionary attacks and has no PMKID attack, and WPA3's mandatory PMF
    rejects deauth. A WPA2/WPA3 transition AP still exposes a crackable WPA2
    handshake, so it is not skipped."""
    privacy = ap.privacy.upper()
    return ("WPA3" in privacy or "SAE" in privacy) and "WPA2" not in privacy
