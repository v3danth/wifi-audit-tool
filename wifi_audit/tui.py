#!/usr/bin/env python3
"""ntop-style interactive TUI for selecting Wi-Fi audit targets.

Live-reads the CSV that `airodump-ng -w <prefix> --output-format csv` writes, so
the table updates as networks appear. Navigate with the keyboard or the mouse,
toggle the targets you are AUTHORIZED to test, then press Enter to attest and run
capture + aircrack-ng on just those.

Controls:
  Up/Down or k/j ... move cursor          Space / click ... toggle a target
  a .............. select all (visible)   c ............. clear selection
  r .............. force refresh now       Enter ......... proceed with selected
  q / Esc ........ quit without running

curses is stdlib, so no extra dependencies. For AUTHORIZED engagements only --
you are responsible for selecting only in-scope networks.
"""
from __future__ import annotations

import contextlib
import curses
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .scan import AP, parse_scan

__all__ = ["select_targets"]

_TOP = 3                      # rows above the AP table: title + column header + gap
_FRAME_MS = 100              # render cadence; getch doubles as the frame clock
_ESC_DELAY_MS = 25          # don't wait the default 1s after Esc before it registers
_STALE_AFTER = 4.0          # CSV older than this => the scan looks stopped
_SPINNER = "|/-\\"          # liveness indicator so the UI never looks frozen
# React to clicks only. REPORT_MOUSE_POSITION would flood the input queue with
# motion events and starve keystrokes -- the cause of the a/c/q lag.
_MOUSE_TOGGLE = curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED

# Input loop outcomes (a small state machine, kept pure for testing/simulation).
_CONT, _QUIT, _PROCEED, _REFRESH = range(4)


@dataclass
class _Model:
    """Everything the selector shows and mutates in response to a keystroke.
    Pure data so the input handling can be unit-tested and user-simulated
    without a terminal."""

    aps: list[AP]
    cursor: int = 0
    selected: set[str] = field(default_factory=set)


def _move_down(model: _Model) -> int:
    """Move the cursor down one row, stopping at the last AP."""
    if model.aps:
        model.cursor = min(len(model.aps) - 1, model.cursor + 1)
    return _CONT


def _move_up(model: _Model) -> int:
    """Move the cursor up one row, stopping at the first AP."""
    model.cursor = max(0, model.cursor - 1)
    return _CONT


def _toggle_cursor(model: _Model) -> int:
    """Toggle selection of the AP under the cursor."""
    if model.aps:
        _toggle(model.selected, model.aps[model.cursor].bssid)
    return _CONT


def _select_all(model: _Model) -> int:
    """Select every AP in the table."""
    model.selected.update(ap.bssid for ap in model.aps)
    return _CONT


def _clear(model: _Model) -> int:
    """Clear the whole selection."""
    model.selected.clear()
    return _CONT


def _enter(model: _Model) -> int:
    """Proceed with the selection, or do nothing if none is chosen yet."""
    return _PROCEED if model.selected else _CONT


def _quit(_model: _Model) -> int:
    return _QUIT


def _request_refresh(_model: _Model) -> int:
    return _REFRESH


# Keystroke -> handler: an O(1) dispatch table (a "switch" kept as data), rather
# than an if/elif chain. Several keys may share one handler (q/Esc, Enter forms,
# arrows and vi keys). Mouse is handled by the loop, which has the click geometry.
_KEY_ACTIONS: dict[int, Callable[[_Model], int]] = {
    ord("q"): _quit, 27: _quit,                               # q / Esc
    curses.KEY_DOWN: _move_down, ord("j"): _move_down,
    curses.KEY_UP: _move_up, ord("k"): _move_up,
    ord(" "): _toggle_cursor,
    ord("a"): _select_all,
    ord("c"): _clear,
    ord("r"): _request_refresh,
    curses.KEY_ENTER: _enter, 10: _enter, 13: _enter,         # Enter forms
}


def _apply_key(model: _Model, key: int) -> int:
    """Apply one keystroke via the dispatch table, returning the loop outcome.
    An unbound key is a clean no-op (_CONT)."""
    handler = _KEY_ACTIONS.get(key)
    return handler(model) if handler is not None else _CONT


def _load(csv_path: str) -> list[AP]:
    """Load APs from the live CSV, or an empty list if it is not there yet."""
    try:
        return parse_scan(csv_path)
    except FileNotFoundError:
        return []


def _mtime(csv_path: str) -> float:
    """CSV last-modified time, or -1 if it is not there yet. Used to skip
    re-parsing an unchanged file every refresh tick."""
    try:
        return os.stat(csv_path).st_mtime
    except OSError:
        return -1.0


def _toggle(selected: set[str], bssid: str) -> None:
    """Add or remove one BSSID from the selection."""
    selected.discard(bssid) if bssid in selected else selected.add(bssid)


def _hline(win: curses.window, y: int, text: str, w: int, attr: int) -> None:
    """Draw a full-width line, tolerating curses' bottom-right-corner quirk:
    writing the screen's last cell leaves the cursor unable to advance and
    raises ERR, which must not crash the selector (it happens on the footer row
    and on any resize). The visible line is still drawn."""
    with contextlib.suppress(curses.error):
        win.addnstr(y, 0, text.ljust(w), w, attr)


def _init_colors() -> None:
    """Set up the colour pairs used by the selector, if the terminal has them."""
    if not curses.has_colors():
        return
    curses.start_color()
    curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)   # cursor row
    curses.init_pair(2, curses.COLOR_GREEN, -1)                  # selected mark
    curses.init_pair(3, curses.COLOR_CYAN, -1)                   # header
    curses.init_pair(4, curses.COLOR_YELLOW, -1)                 # footer/warn


def _scroll_start(cursor: int, visible: int) -> int:
    """First table row to show so the cursor stays on screen."""
    return max(0, cursor - visible + 1) if cursor >= visible else 0


def _status(aps_count: int, selected_count: int, age: float | None,
            spin: str) -> str:
    """The live status line: a spinner and scan freshness so the UI visibly
    shows it is working, never a frozen screen. `age` is seconds since the CSV
    last changed, or None if it is not there yet."""
    if age is None:
        state = f"{spin} waiting for scan -- is airodump-ng running?"
    elif age <= _STALE_AFTER:
        state = f"{spin} scanning (updated {age:.0f}s ago)"
    else:
        state = f"! scan idle for {age:.0f}s -- is airodump-ng still running?"
    return f" {state}   ·   {aps_count} APs  ·  {selected_count} selected "


def _draw(stdscr: curses.window, model: _Model, age: float | None,
          spin: str) -> int:
    """Render one frame and return the scroll offset (needed to map a mouse click
    back to a row). Cheap enough to call every frame: curses diffs the update."""
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    aps, selected, cursor = model.aps, model.selected, model.cursor

    title = " wifi-audit  ·  live target selector  (AUTHORIZED networks only) "
    _hline(stdscr, 0, title, w, curses.color_pair(3) | curses.A_BOLD)
    _hline(stdscr, 1, _status(len(aps), len(selected), age, spin), w,
           curses.color_pair(4))

    visible = max(1, h - _TOP - 2)
    start = _scroll_start(cursor, visible)
    for i in range(start, min(len(aps), start + visible)):
        ap = aps[i]
        mark = "[x]" if ap.bssid in selected else "[ ]"
        line = (f" {mark:>3} {i + 1:>3}  {ap.bssid:<18} {ap.channel:>3} "
                f"{ap.power:>4}  {ap.privacy:<8} {ap.essid}")
        attr = curses.A_NORMAL
        if i == cursor:
            attr = curses.color_pair(1) | curses.A_BOLD
        elif ap.bssid in selected:
            attr = curses.color_pair(2)
        _hline(stdscr, _TOP + (i - start), line, w, attr)

    foot1 = " [Space/click] toggle   [a] all   [c] clear   [r] refresh"
    foot2 = " [Enter] proceed with selected   [q/Esc] quit"
    _hline(stdscr, h - 2, foot1, w, curses.color_pair(4))
    _hline(stdscr, h - 1, foot2, w, curses.color_pair(4))
    stdscr.refresh()
    return start


def _chosen(model: _Model) -> list[AP]:
    """The selected APs, in table order."""
    return [ap for ap in model.aps if ap.bssid in model.selected]


def _handle_mouse(stdscr: curses.window, model: _Model, start: int) -> None:
    """Move the cursor to a clicked row and toggle it on a button press."""
    with contextlib.suppress(curses.error):
        _id, _mx, my, _z, bstate = curses.getmouse()
        row = start + (my - _TOP)
        if 0 <= row < len(model.aps):
            model.cursor = row
            if bstate & _MOUSE_TOGGLE:
                _toggle(model.selected, model.aps[row].bssid)


def _run_ui(stdscr: curses.window, csv_path: str,
            refresh: float) -> list[AP] | None:
    curses.curs_set(0)
    curses.use_default_colors()
    with contextlib.suppress(curses.error):
        curses.set_escdelay(_ESC_DELAY_MS)
    with contextlib.suppress(curses.error):
        curses.mousemask(_MOUSE_TOGGLE)
    # getch blocks at most one frame, returning instantly when a key is ready;
    # that frame tick also animates the spinner. Draining is non-blocking.
    stdscr.timeout(_FRAME_MS)
    _init_colors()

    model = _Model(aps=_load(csv_path))
    start = 0
    last_load = 0.0
    last_mtime = -2.0

    while True:
        # Input: one blocking (<= one frame) read, then drain the rest with no
        # wait. One event per redraw was what let input pile up and feel laggy.
        try:
            key = stdscr.getch()
        except KeyboardInterrupt:
            return None
        if key != -1:
            stdscr.nodelay(True)
            while key != -1:
                if key == curses.KEY_MOUSE:
                    _handle_mouse(stdscr, model, start)
                else:
                    outcome = _apply_key(model, key)
                    if outcome == _QUIT:
                        return None
                    if outcome == _PROCEED:
                        return _chosen(model)
                    if outcome == _REFRESH:
                        last_load = 0.0
                        last_mtime = -2.0
                key = stdscr.getch()
            stdscr.nodelay(False)
            stdscr.timeout(_FRAME_MS)

        now = time.time()
        if now - last_load >= refresh:
            last_load = now
            mtime = _mtime(csv_path)
            if mtime != last_mtime:          # reparse only when the file changed
                last_mtime = mtime
                if fresh := _load(csv_path):
                    model.aps = fresh
        if model.aps:
            model.cursor = max(0, min(model.cursor, len(model.aps) - 1))

        age = None if last_mtime < 0 else max(0.0, now - last_mtime)
        spin = _SPINNER[int(now / (_FRAME_MS / 1000)) % len(_SPINNER)]
        start = _draw(stdscr, model, age, spin)


def select_targets(csv_path: str, refresh: float = 2.0) -> list[AP]:
    """Run the live curses selector and return the chosen APs (possibly empty).
    Wraps curses setup/teardown so the caller gets a plain list back."""
    selected = curses.wrapper(_run_ui, csv_path, refresh)
    return selected or []
