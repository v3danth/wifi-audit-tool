"""Tests for handshake cracking: key parsing, the found/not-found result, and
the missing-suite error. No real airodump-ng/aircrack-ng is invoked."""
from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from wifi_audit import capture
from wifi_audit.scan import AP

_AP = AP("AA:BB:CC:DD:EE:FF", "6", "-42", "WPA2", "TestNet")


def _run_result(stdout: str, stderr: str = "") -> SimpleNamespace:
    """Stand in for subprocess.run's CompletedProcess."""
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)


@pytest.mark.parametrize("line,expected", [
    ("KEY FOUND! [ hunter2pass ]", "hunter2pass"),
    ("KEY FOUND! [ pass with spaces ]", "pass with spaces"),
    ("  KEY FOUND! [secret]  ", "secret"),
])
def test_key_found_regex_extracts_key(line: str, expected: str) -> None:
    """aircrack-ng prints the passphrase between brackets; the regex pulls it out
    with any surrounding whitespace trimmed."""
    match = capture._KEY_FOUND.search(line)
    assert match is not None
    assert match.group(1) == expected


def test_crack_returns_key_on_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """_crack returns the recovered passphrase when aircrack-ng reports one."""
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **k: _run_result("KEY FOUND! [ letmein99 ]\n"))
    assert capture._crack(Path("cap-01.cap"), _AP.bssid, "wl.txt") == "letmein99"


def test_crack_returns_none_when_not_in_dictionary(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A dictionary miss yields None, not an exception."""
    monkeypatch.setattr(subprocess, "run",
                        lambda *a, **k: _run_result("Passphrase not in dictionary\n"))
    assert capture._crack(Path("cap-01.cap"), _AP.bssid, "wl.txt") is None


def test_crack_missing_aircrack_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """When aircrack-ng is not installed, the caller gets AircrackMissing."""
    def not_installed(*_a: object, **_k: object) -> None:
        raise FileNotFoundError("aircrack-ng")

    monkeypatch.setattr(subprocess, "run", not_installed)
    with pytest.raises(capture.AircrackMissing):
        capture._crack(Path("cap-01.cap"), _AP.bssid, "wl.txt")


def test_audit_target_captures_then_cracks(monkeypatch: pytest.MonkeyPatch) -> None:
    """audit_target wires capture -> crack and returns the crack result."""
    monkeypatch.setattr(capture, "_capture_handshake",
                        lambda ap, iface, secs, deauth: Path("cap-01.cap"))
    monkeypatch.setattr(capture, "_crack",
                        lambda cap, bssid, wl: "phonekey123")
    assert capture.audit_target(_AP, "wlan0mon", "wl.txt", 60) == "phonekey123"
