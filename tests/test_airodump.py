"""Tests that the background scan is detached from the terminal, so it cannot
steal the selector's keystrokes (the cause of the auto-mode input lag)."""
from __future__ import annotations

import subprocess

import pytest

from wifi_audit import airodump


def test_background_scan_detaches_from_terminal(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """A background scan silences output, closes stdin and starts its own
    session, so it never competes for the keyboard with the curses TUI."""
    seen: dict[str, object] = {}

    def fake_popen(cmd: list[str], **kwargs: object) -> str:
        seen["cmd"] = cmd
        seen.update(kwargs)
        return "proc"

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    airodump.start_background_scan("wlan0mon", "scan")
    assert seen["stdin"] == subprocess.DEVNULL
    assert seen["stdout"] == subprocess.DEVNULL
    assert seen["start_new_session"] is True


def test_foreground_scan_keeps_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A foreground scan keeps airodump's own live display (no redirection)."""
    seen: dict[str, object] = {}

    def fake_popen(cmd: list[str], **kwargs: object) -> object:
        seen.update(kwargs)
        return _InstantProc()

    class _InstantProc:
        def wait(self, timeout: object = None) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    airodump.run_foreground_scan("wlan0mon", "scan", seconds=1)
    assert seen["stdout"] is None
    assert seen["start_new_session"] is False
