"""Tests for CLI wiring: spec mapping, inline wordlist resolution, and the
audit loop that continues past failures and reports a summary."""
from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from wifi_audit import attest, capture, cli, wordlist
from wifi_audit.scan import AP


def _wordlist_args(**overrides: object) -> argparse.Namespace:
    """An args namespace carrying every wordlist-source field, as the parser
    would produce for the wordlist/auto subcommands."""
    base: dict[str, object] = {
        "wordlist": None, "wordlist_out": "out.txt", "region": "US",
        "start": None, "count": 1, "defaults": False, "github_common": False,
        "ssid": [], "bssid": [], "hex_style": False, "digits": None,
        "digit_prefix": "", "phone_prefix": None, "all_phones": False,
        "phone_length": None, "mangle": False}
    base.update(overrides)
    return argparse.Namespace(**base)


def _audit_args(**overrides: object) -> argparse.Namespace:
    """An args namespace for the capture/crack stage."""
    base: dict[str, object] = {
        "iface": "wlan0mon", "wordlist": "wl.txt", "seconds": 1, "deauth": 0,
        "log": "scope.log", "dry_run": False}
    base.update(overrides)
    return argparse.Namespace(**base)


def _ap(name: str, bssid: str) -> AP:
    return AP(bssid, "6", "-40", "WPA2", name)


# --- spec mapping -----------------------------------------------------------

def test_all_phones_becomes_empty_prefix() -> None:
    """--all-phones with no --phone-prefix means 'sweep the whole region', which
    the spec encodes as an empty (not None) phone_prefix."""
    spec = cli._spec_from_args(_wordlist_args(all_phones=True))
    assert spec.phone_prefix == ""


def test_spec_passes_github_common_through() -> None:
    """--github-common reaches the spec so the GitHub source is included."""
    assert cli._spec_from_args(_wordlist_args(github_common=True)).github_common


# --- wordlist resolution for `auto` -----------------------------------------

def test_resolve_prefers_given_wordlist() -> None:
    """An explicit --wordlist is used verbatim, with no inline build."""
    assert cli._resolve_wordlist(_wordlist_args(wordlist="given.txt")) == "given.txt"


def test_resolve_builds_inline(tmp_path: Path) -> None:
    """With no --wordlist but a source flag, auto builds a file and returns it."""
    out = tmp_path / "auto_wordlist.txt"
    args = _wordlist_args(wordlist_out=str(out), region="IN",
                          start=9876543210, count=2)
    path = cli._resolve_wordlist(args)
    assert path == str(out)
    assert "9876543210" in out.read_text(encoding="utf-8")


def test_resolve_defaults_to_all_list_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No file and no flags falls back to the finite word sources (defaults +
    GitHub common + mangle), not an error -- so a bare `auto` just works."""
    monkeypatch.setattr(wordlist.remote_wordlist, "common",
                        lambda: iter(["commonpass1", "routeradmin"]))
    out = tmp_path / "auto_wordlist.txt"
    path = cli._resolve_wordlist(_wordlist_args(wordlist_out=str(out)))
    assert path == str(out)
    body = out.read_text(encoding="utf-8")
    assert "commonpass1" in body     # the GitHub common source was included
    assert out.stat().st_size > 0


# --- the audit loop ---------------------------------------------------------

def test_run_audit_continues_and_summarizes(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """One target failing to capture must not abort the rest; the summary counts
    only the handshakes actually cracked."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)
    cracked = {"NetA": "foundkey1"}

    def fake_audit(ap: AP, iface: str, wl: str, secs: int, deauth: int = 0) -> str:
        if ap.essid == "NetB":
            raise OSError("adapter vanished")
        return cracked.get(ap.essid)  # type: ignore[return-value]

    monkeypatch.setattr(capture, "audit_target", fake_audit)
    aps = [_ap("NetA", "AA:00:00:00:00:01"),
           _ap("NetB", "AA:00:00:00:00:02"),
           _ap("NetC", "AA:00:00:00:00:03")]

    with caplog.at_level("INFO"):
        rc = cli._run_audit(aps, _audit_args())
    assert rc == 0
    text = caplog.text
    assert "CRACKED  NetA" in text
    assert "1 of 3 handshake(s) cracked." in text


def test_run_audit_missing_suite_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing aircrack-ng fails every target, so the run stops with code 1."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)

    def missing(*_a: object, **_k: object) -> str:
        raise capture.AircrackMissing("aircrack-ng not found")

    monkeypatch.setattr(capture, "audit_target", missing)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")], _audit_args())
    assert rc == 1


def test_run_audit_dry_run_skips_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    """--dry-run attests and logs but never captures."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)

    def forbidden(*_a: object, **_k: object) -> str:
        raise AssertionError("capture must not run during a dry run")

    monkeypatch.setattr(capture, "audit_target", forbidden)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")],
                        _audit_args(dry_run=True))
    assert rc == 0


def test_run_audit_unconfirmed_scope_does_nothing(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """If the operator does not confirm scope, no target is touched."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: False)

    def forbidden(*_a: object, **_k: object) -> str:
        raise AssertionError("capture must not run without scope confirmation")

    monkeypatch.setattr(capture, "audit_target", forbidden)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")], _audit_args())
    assert rc == 0


def test_run_audit_empty_selection() -> None:
    """Selecting nothing is a clean no-op."""
    assert cli._run_audit([], _audit_args()) == 0
