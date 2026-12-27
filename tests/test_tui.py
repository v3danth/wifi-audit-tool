"""Tests for the TUI's guarded line writer, which must survive curses' ERR on
the screen's bottom-right cell (the crash that took down live selection)."""
from __future__ import annotations

import curses

from wifi_audit import tui


class _FakeWin:
    """Minimal curses-window stand-in recording addnstr calls."""

    def __init__(self, raise_on_last: int | None = None) -> None:
        self.calls: list[tuple[int, str, int]] = []
        self.raise_on_last = raise_on_last

    def addnstr(self, y: int, x: int, text: str, n: int, attr: int) -> None:
        self.calls.append((y, text, n))
        if self.raise_on_last is not None and y == self.raise_on_last:
            raise curses.error("addnwstr() returned ERR")


def test_hline_swallows_bottom_corner_error() -> None:
    """A curses.error from writing the last row must not propagate."""
    win = _FakeWin(raise_on_last=23)
    tui._hline(win, 23, "footer", 80, 0)  # type: ignore[arg-type]
    assert win.calls  # the write was attempted


def test_hline_pads_to_full_width() -> None:
    """The line is padded so the whole row carries the bar's attribute."""
    win = _FakeWin()
    tui._hline(win, 0, "title", 20, 0)  # type: ignore[arg-type]
    _y, text, n = win.calls[0]
    assert text == "title".ljust(20)
    assert n == 20
