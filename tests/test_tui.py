"""Tests for the TUI's guarded line writer, which must survive curses' ERR on
the screen's bottom-right cell (the crash that took down live selection)."""
from __future__ import annotations

import curses

from wifi_audit import tui
from wifi_audit.scan import AP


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


def test_toggle_adds_then_removes() -> None:
    """Toggling the same BSSID selects it, then clears it."""
    selected: set[str] = set()
    tui._toggle(selected, "AA:BB")
    assert selected == {"AA:BB"}
    tui._toggle(selected, "AA:BB")
    assert selected == set()


def test_mtime_missing_file_is_negative(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """A not-yet-written CSV reports -1 so the first real write looks changed."""
    assert tui._mtime(str(tmp_path / "nope.csv")) == -1.0


def test_scroll_start_keeps_cursor_visible() -> None:
    """The table scrolls only once the cursor passes the last visible row."""
    assert tui._scroll_start(cursor=3, visible=10) == 0     # fits on screen
    assert tui._scroll_start(cursor=12, visible=10) == 3    # scrolled down


# --- the input state machine (modelled, so it can be simulated) --------------

def _aps(n: int) -> list[AP]:
    return [AP(f"AA:BB:CC:00:00:{i:02X}", "6", "-40", "WPA2", f"net{i}")
            for i in range(n)]


def test_apply_key_select_all_and_clear() -> None:
    """'a' selects every AP; 'c' clears the selection."""
    model = tui._Model(aps=_aps(5))
    assert tui._apply_key(model, ord("a")) == tui._CONT
    assert len(model.selected) == 5
    assert tui._apply_key(model, ord("c")) == tui._CONT
    assert model.selected == set()


def test_apply_key_space_toggles_cursor_row() -> None:
    """Space toggles the AP under the cursor, on then off."""
    model = tui._Model(aps=_aps(3), cursor=1)
    tui._apply_key(model, ord(" "))
    assert model.selected == {"AA:BB:CC:00:00:01"}
    tui._apply_key(model, ord(" "))
    assert model.selected == set()


def test_apply_key_movement_clamps() -> None:
    """j/k move the cursor and never run off either end of the list."""
    model = tui._Model(aps=_aps(3))
    for _ in range(10):
        tui._apply_key(model, ord("j"))
    assert model.cursor == 2                     # clamped at the last row
    for _ in range(10):
        tui._apply_key(model, ord("k"))
    assert model.cursor == 0                     # clamped at the first row


def test_apply_key_enter_needs_a_selection() -> None:
    """Enter proceeds only when something is selected, else it is a no-op."""
    model = tui._Model(aps=_aps(2))
    assert tui._apply_key(model, 10) == tui._CONT        # nothing selected yet
    tui._apply_key(model, ord("a"))
    assert tui._apply_key(model, 10) == tui._PROCEED


def test_apply_key_quit_and_refresh() -> None:
    """q quits; r asks the loop to reparse."""
    model = tui._Model(aps=_aps(1))
    assert tui._apply_key(model, ord("q")) == tui._QUIT
    assert tui._apply_key(model, 27) == tui._QUIT        # Esc
    assert tui._apply_key(model, ord("r")) == tui._REFRESH


def test_apply_key_ignores_unknown_keys() -> None:
    """A key with no binding changes nothing and is a clean no-op."""
    model = tui._Model(aps=_aps(3), cursor=1)
    before = (model.cursor, set(model.selected))
    assert tui._apply_key(model, ord("Z")) == tui._CONT
    assert (model.cursor, model.selected) == before


def test_simulated_key_burst_processes_every_key_fast() -> None:
    """Simulate a user hammering the selector: thousands of mixed keystrokes are
    all processed (none dropped) in well under one 100ms frame, proving the lag
    was never in the key handling itself."""
    import random
    import time

    model = tui._Model(aps=_aps(200))
    keys = [ord(c) for c in "jkac "] + [curses.KEY_UP, curses.KEY_DOWN]
    rnd = random.Random(0)
    burst = [rnd.choice(keys) for _ in range(20_000)]

    t = time.perf_counter()
    handled = [tui._apply_key(model, k) for k in burst]
    elapsed = time.perf_counter() - t

    assert len(handled) == len(burst)            # every keystroke acted on
    assert all(o == tui._CONT for o in handled)  # these keys never quit/proceed
    assert elapsed < 0.05, f"20k keys took {elapsed*1000:.1f}ms"  # < one frame


def test_status_shows_scanning_then_idle() -> None:
    """The status line animates liveness and flags a stalled scan."""
    assert "waiting" in tui._status(0, 0, None, "|")
    assert "scanning" in tui._status(10, 2, 1.0, "/")
    assert "idle" in tui._status(10, 2, 30.0, "-")
