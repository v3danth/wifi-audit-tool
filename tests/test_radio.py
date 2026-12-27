"""Tests for how a card is freed for monitor mode and handed back, so a second
(built-in) NIC is not dropped unless there is no gentler option."""
from __future__ import annotations

import pytest

from wifi_audit import radio


def test_release_prefers_nmcli(monkeypatch: pytest.MonkeyPatch) -> None:
    """When nmcli can unmanage just this interface, that is used and the global
    airmon-ng kill (which drops all Wi-Fi) is never run."""
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(radio, "_nmcli", lambda *a: (calls.append(a) or True))
    monkeypatch.setattr(radio, "_airmon",
                        lambda *a: pytest.fail("global kill must not run"))
    assert radio.release_interface("wlx123") == "nmcli"
    assert ("device", "set", "wlx123", "managed", "no") in calls


def test_release_falls_back_to_global(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no nmcli, it falls back to airmon-ng check kill and says so."""
    monkeypatch.setattr(radio, "_nmcli", lambda *a: False)
    killed: list[tuple[str, ...]] = []
    monkeypatch.setattr(radio, "_airmon", lambda *a: killed.append(a))
    assert radio.release_interface("wlan0") == "global"
    assert ("check", "kill") in killed


def test_restore_nmcli_remanages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Restoring an nmcli release hands the interface back to NetworkManager."""
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(radio, "_nmcli", lambda *a: (calls.append(a) or True))
    radio.restore_interface("wlx123", "nmcli")
    assert ("device", "set", "wlx123", "managed", "yes") in calls


def test_restore_global_restarts_networkmanager(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """Restoring a global kill restarts NetworkManager; nmcli is not touched."""
    restarted: list[bool] = []
    monkeypatch.setattr(radio, "restore_networking",
                        lambda: restarted.append(True))
    monkeypatch.setattr(radio, "_nmcli",
                        lambda *a: pytest.fail("nmcli must not run for global"))
    radio.restore_interface("wlan0", "global")
    assert restarted == [True]


def test_restore_none_is_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    """With --no-kill nothing was released, so nothing is restored."""
    monkeypatch.setattr(radio, "_nmcli", lambda *a: pytest.fail("no-op expected"))
    monkeypatch.setattr(radio, "restore_networking",
                        lambda: pytest.fail("no-op expected"))
    radio.restore_interface("wlan0", "none")


def test_interface_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    """Present interfaces are detected; a vanished adapter reads as absent, and a
    missing `iw` does not raise (treated as gone)."""
    monkeypatch.setattr(radio, "_iw_dev_types",
                        lambda: {"wlan0mon": "monitor", "wlp5s0": "managed"})
    assert radio.interface_exists("wlan0mon")
    assert not radio.interface_exists("wlx2887bac7faa3")

    def boom() -> dict[str, str]:
        raise radio.MonitorError("iw not found")

    monkeypatch.setattr(radio, "_iw_dev_types", boom)
    assert not radio.interface_exists("wlan0mon")
