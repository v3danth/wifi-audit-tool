"""Tests for CLI wiring: spec mapping, inline wordlist resolution, and the
audit loop that continues past failures and reports a summary."""
from __future__ import annotations

import argparse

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
        "log": "scope.log", "dry_run": False, "hashcat": False, "pmkid": False,
        "force": False}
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


# --- wordlist source for `auto` ---------------------------------------------

def test_source_prefers_given_wordlist() -> None:
    """An explicit --wordlist is used verbatim (a file path), not streamed."""
    assert cli._auto_source(_wordlist_args(wordlist="given.txt")) == "given.txt"


def test_source_streams_from_flags() -> None:
    """With no --wordlist but a source flag, auto returns a factory that streams
    the built candidates (a fresh iterator each call)."""
    source = cli._auto_source(_wordlist_args(region="IN", start=9876543210, count=2))
    assert callable(source)
    assert "9876543210" in list(source())


def test_source_defaults_to_all_sources() -> None:
    """No file and no flags defaults to EVERY source: common/default keys, the
    GitHub common list, mangling, and the full regional phone sweep (empty
    prefix). Returned as a streaming factory so the sweep need not be stored."""
    source = cli._auto_source(_wordlist_args())
    assert callable(source)
    spec = cli._with_default_sources(wordlist.WordlistSpec())
    assert spec.defaults and spec.github_common and spec.mangle
    assert spec.phone_prefix == ""     # the whole-region phone sweep is included


# --- the audit loop ---------------------------------------------------------

def test_run_audit_continues_and_summarizes(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """One target failing to capture must not abort the rest; the summary counts
    only the handshakes actually cracked."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)
    monkeypatch.setattr(cli.radio, "interface_exists", lambda iface: True)
    cracked = {"NetA": "foundkey1"}

    def fake_audit(ap: AP, iface: str, wl: str, secs: int, deauth: int = 0,
                   client: str | None = None, use_hashcat: bool = False,
                   use_pmkid: bool = False) -> str:
        if ap.essid == "NetB":
            raise OSError("adapter vanished")
        return cracked.get(ap.essid)  # type: ignore[return-value]

    monkeypatch.setattr(capture, "audit_target", fake_audit)
    aps = [_ap("NetA", "AA:00:00:00:00:01"),
           _ap("NetB", "AA:00:00:00:00:02"),
           _ap("NetC", "AA:00:00:00:00:03")]

    with caplog.at_level("INFO"):
        rc = cli._run_audit(aps, _audit_args(), "wl.txt")
    assert rc == 0
    text = caplog.text
    assert "CRACKED  NetA" in text
    assert "1 of 3 handshake(s) cracked." in text


def test_run_audit_missing_suite_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing aircrack-ng fails every target, so the run stops with code 1."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)
    monkeypatch.setattr(cli.radio, "interface_exists", lambda iface: True)

    def missing(*_a: object, **_k: object) -> str:
        raise capture.AircrackMissing("aircrack-ng not found")

    monkeypatch.setattr(capture, "audit_target", missing)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")], _audit_args(), "wl.txt")
    assert rc == 1


def test_run_audit_dry_run_skips_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    """--dry-run attests and logs but never captures."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)

    def forbidden(*_a: object, **_k: object) -> str:
        raise AssertionError("capture must not run during a dry run")

    monkeypatch.setattr(capture, "audit_target", forbidden)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")],
                        _audit_args(dry_run=True), "wl.txt")
    assert rc == 0


def test_run_audit_unconfirmed_scope_does_nothing(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """If the operator does not confirm scope, no target is touched."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: False)

    def forbidden(*_a: object, **_k: object) -> str:
        raise AssertionError("capture must not run without scope confirmation")

    monkeypatch.setattr(capture, "audit_target", forbidden)
    rc = cli._run_audit([_ap("NetA", "AA:00:00:00:00:01")], _audit_args(), "wl.txt")
    assert rc == 0


def test_run_audit_skips_sae_unless_forced(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A WPA3/SAE AP is skipped by default (never captured) but attempted with
    --force, so a demo run can still go through the motions."""
    monkeypatch.setattr(attest, "confirm_scope", lambda sel, log: True)
    monkeypatch.setattr(cli.radio, "interface_exists", lambda iface: True)
    attempted: list[str] = []
    monkeypatch.setattr(capture, "audit_target",
                        lambda ap, *a, **k: attempted.append(ap.essid))
    wpa3 = AP("AA:00:00:00:00:09", "6", "-40", "WPA3", "Modern")

    cli._run_audit([wpa3], _audit_args(), "wl.txt")
    assert attempted == []  # skipped

    cli._run_audit([wpa3], _audit_args(force=True), "wl.txt")
    assert attempted == ["Modern"]  # forced


def test_capture_budget_full_window_with_client() -> None:
    """A real client means a targeted deauth and the full capture window."""
    args = _audit_args(seconds=60, deauth=5, pmkid=False)
    assert cli._capture_budget(args, client="11:22:33:44:55:66") == (60, 5)


def test_capture_budget_no_client_shortens_and_drops_deauth() -> None:
    """No client: a broadcast deauth hits no one, so drop it and don't wait the
    full window (capture still early-stops if a client happens to connect)."""
    args = _audit_args(seconds=60, deauth=5, pmkid=False)
    assert cli._capture_budget(args, client=None) == (cli._NO_CLIENT_SECONDS, 0)


def test_capture_budget_pmkid_keeps_window_no_deauth() -> None:
    """PMKID is clientless: full window, never a deauth, even with no client."""
    args = _audit_args(seconds=60, deauth=5, pmkid=True)
    assert cli._capture_budget(args, client=None) == (60, 0)


def test_run_audit_empty_selection() -> None:
    """Selecting nothing is a clean no-op."""
    assert cli._run_audit([], _audit_args(), "wl.txt") == 0
