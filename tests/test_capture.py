"""Tests for handshake cracking: key parsing, the found/not-found result, and
the missing-suite error. No real airodump-ng/aircrack-ng is invoked."""
from __future__ import annotations

import os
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


def test_audit_target_file_source_uses_crack(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A string source is a wordlist file: audit_target routes to _crack."""
    monkeypatch.setattr(capture, "_capture_handshake",
                        lambda ap, iface, secs, deauth, client=None: Path("cap-01.cap"))
    monkeypatch.setattr(capture, "_crack",
                        lambda cap, bssid, wl: "phonekey123")
    assert capture.audit_target(_AP, "wlan0mon", "wl.txt", 60) == "phonekey123"


def test_audit_target_factory_source_streams(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A callable source streams: audit_target routes to _crack_stream and the
    factory is invoked to get a fresh iterator."""
    monkeypatch.setattr(capture, "_capture_handshake",
                        lambda ap, iface, secs, deauth, client=None: Path("cap-01.cap"))
    seen: dict[str, object] = {}

    def fake_stream(cap: Path, bssid: str, candidates: object) -> str:
        seen["candidates"] = list(candidates)  # type: ignore[arg-type]
        return "streamedkey"

    monkeypatch.setattr(capture, "_crack_stream", fake_stream)
    source = lambda: iter(["aaaaaaaa", "bbbbbbbb"])  # noqa: E731
    assert capture.audit_target(_AP, "wlan0mon", source, 60) == "streamedkey"
    assert seen["candidates"] == ["aaaaaaaa", "bbbbbbbb"]


def test_deauth_targets_client_when_given(monkeypatch: pytest.MonkeyPatch) -> None:
    """A client MAC makes the deauth targeted (aireplay-ng -c); without one it is
    a broadcast deauth."""
    cmds: list[list[str]] = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: cmds.append(cmd))
    capture._deauth("AA:BB:CC:DD:EE:FF", "wlan0mon", 5, client="DE:AD:BE:EF:00:01")
    capture._deauth("AA:BB:CC:DD:EE:FF", "wlan0mon", 5)
    assert "-c" in cmds[0] and "DE:AD:BE:EF:00:01" in cmds[0]
    assert "-c" not in cmds[1]


@pytest.mark.parametrize("output,expected", [
    ("   1  AA:BB:CC:DD:EE:FF  TestNet   WPA (1 handshake)", True),
    ("   1  aa:bb:cc:dd:ee:ff  TestNet   WPA (1 handshake)", True),   # case
    ("   1  AA:BB:CC:DD:EE:FF  TestNet   WPA (0 handshake)", True),   # names it + word
    ("   1  AA:BB:CC:DD:EE:FF  TestNet   WPA", False),                # no handshake word
    ("   1  11:22:33:44:55:66  Other     WPA (1 handshake)", False),  # other AP
    ("", False),
])
def test_has_handshake_parsing(output: str, expected: bool) -> None:
    """Handshake detection keys off the target BSSID appearing on a line that
    also mentions a handshake."""
    assert capture._has_handshake(output, _AP.bssid) is expected


def test_handshake_captured_missing_cap_is_false(tmp_path: Path) -> None:
    """No capture file yet means keep capturing, never crash."""
    assert capture._handshake_captured(tmp_path / "nope.cap", _AP.bssid) is False


def test_capture_stops_early_on_handshake(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """Capture terminates airodump as soon as the handshake is detected, instead
    of waiting out the full window."""
    class FakeDump:
        def __init__(self) -> None:
            self.polls = 0
            self.terminated = False

        def wait(self, timeout: float) -> int:
            self.polls += 1
            raise subprocess.TimeoutExpired("airodump-ng", timeout)

        def poll(self) -> int | None:
            return None if not self.terminated else 0

        def terminate(self) -> None:
            self.terminated = True

    fake = FakeDump()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: fake)
    # Handshake shows up on the second poll.
    seen = {"n": 0}

    def detector(cap: Path, bssid: str) -> bool:
        seen["n"] += 1
        return seen["n"] >= 2

    monkeypatch.setattr(capture, "_handshake_captured", detector)
    capture._capture_handshake(_AP, "wlan0mon", seconds=300, deauth=0)
    assert fake.terminated
    assert seen["n"] == 2            # stopped right after detection, not at 300s


def _fake_aircrack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Put a fake aircrack-ng on PATH that reads candidates from stdin and prints
    the KEY FOUND banner when it sees the line 'winner'."""
    script = tmp_path / "aircrack-ng"
    script.write_text(
        "#!/usr/bin/env bash\n"
        "while IFS= read -r line; do\n"
        '  if [ "$line" = "winner" ]; then echo "KEY FOUND! [ winner ]"; exit 0; fi\n'
        "done\n"
        'echo "Passphrase not in dictionary"\n', encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")


def test_crack_stream_finds_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Streaming feeds stdin and detects the key from aircrack-ng's output."""
    _fake_aircrack(tmp_path, monkeypatch)
    cands = iter(["nope1234", "stillno5", "winner", "unused99"])
    assert capture._crack_stream(Path("cap-01.cap"), _AP.bssid, cands) == "winner"


def test_crack_stream_exhausts_without_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """When the candidates run out with no match, the stream returns None."""
    _fake_aircrack(tmp_path, monkeypatch)
    cands = iter(["nope1234", "stillno5", "lastword"])
    assert capture._crack_stream(Path("cap-01.cap"), _AP.bssid, cands) is None


def test_crack_stream_missing_aircrack_raises(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing aircrack-ng surfaces as AircrackMissing, not a raw OSError."""
    def no_exec(*_a: object, **_k: object) -> object:
        raise FileNotFoundError("aircrack-ng")

    monkeypatch.setattr(subprocess, "Popen", no_exec)
    with pytest.raises(capture.AircrackMissing):
        capture._crack_stream(Path("cap-01.cap"), _AP.bssid, iter(["x"]))
