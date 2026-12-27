"""Tests for parsing the airodump-ng CSV: access points and the station table
used to pick an associated client for a targeted deauth."""
from __future__ import annotations

from pathlib import Path

from wifi_audit import scan

_CSV = """\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, \
Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:FF, 2026-01-01 10:00:00, 2026-01-01 10:05:00, 6, 130, WPA2, \
CCMP, PSK, -42, 100, 5, 0.0.0.0, 6, HomeWiFi,
11:22:33:44:55:66, 2026-01-01 10:00:00, 2026-01-01 10:05:00, 11, 130, WPA2, \
CCMP, PSK, -60, 80, 2, 0.0.0.0, 5, OtherAP,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, \
Probed ESSIDs
DE:AD:BE:EF:00:01, 2026-01-01 10:01:00, 2026-01-01 10:05:00, -48, 50, \
AA:BB:CC:DD:EE:FF, HomeWiFi
CA:FE:CA:FE:00:02, 2026-01-01 10:02:00, 2026-01-01 10:05:00, -70, 10, \
(not associated), SomeProbe
"""


def _write(tmp_path: Path) -> str:
    csv = tmp_path / "scan-01.csv"
    csv.write_text(_CSV, encoding="utf-8")
    return str(csv)


def test_parse_scan_reads_aps(tmp_path: Path) -> None:
    """The AP table is parsed and stops before the station section."""
    aps = scan.parse_scan(_write(tmp_path))
    assert [ap.essid for ap in aps] == ["HomeWiFi", "OtherAP"]
    assert aps[0].bssid == "AA:BB:CC:DD:EE:FF"
    assert aps[0].channel == "6"


def test_parse_clients_reads_station_table(tmp_path: Path) -> None:
    """Stations are read from the table after the AP section, with their
    associated BSSID (or the not-associated marker)."""
    clients = scan.parse_clients(_write(tmp_path))
    assert len(clients) == 2
    assert clients[0].station == "DE:AD:BE:EF:00:01"
    assert clients[0].bssid == "AA:BB:CC:DD:EE:FF"
    assert clients[1].bssid == "(not associated)"


def test_client_for_finds_associated_station(tmp_path: Path) -> None:
    """client_for returns a station associated with the BSSID, case-insensitive,
    and skips unassociated ones."""
    clients = scan.parse_clients(_write(tmp_path))
    assert scan.client_for(clients, "aa:bb:cc:dd:ee:ff") == "DE:AD:BE:EF:00:01"
    assert scan.client_for(clients, "11:22:33:44:55:66") is None  # no client
    assert scan.client_for([], "AA:BB:CC:DD:EE:FF") is None


def _ap(privacy: str) -> scan.AP:
    return scan.AP("AA:BB:CC:DD:EE:FF", "6", "-40", privacy, "Net")


def test_is_sae_only_flags_wpa3_but_not_transition() -> None:
    """WPA3/SAE-only is uncrackable by this tool and is flagged; a WPA2/WPA3
    transition AP still exposes a WPA2 handshake, so it is not."""
    assert scan.is_sae_only(_ap("WPA3"))
    assert scan.is_sae_only(_ap("WPA3 CCMP SAE"))
    assert not scan.is_sae_only(_ap("WPA2"))
    assert not scan.is_sae_only(_ap("WPA2 WPA3"))  # transition mode
    assert not scan.is_sae_only(_ap("WPA2 CCMP PSK"))
