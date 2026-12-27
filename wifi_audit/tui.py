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

from .scan import AP, parse_scan

__all__ = ["select_targets"]

_TOP = 3                      # rows above the AP table: title + column header + gap
_POLL_MS = 50                # input poll interval; kept short for responsiveness
# React to clicks only. REPORT_MOUSE_POSITION would flood the input queue with
# motion events and starve keystrokes -- the cause of the a/c/q lag.
_MOUSE_TOGGLE = curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED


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


def _draw(stdscr: curses.window, aps: list[AP], selected: set[str],
          cursor: int) -> int:
    """Render one frame and return the scroll offset (needed to map a mouse
    click back to a row). Called only when something changed."""
    stdscr.erase()
    h, w = stdscr.getmaxyx()

    title = " wifi-audit  ·  live target selector  (AUTHORIZED networks only) "
    _hline(stdscr, 0, title, w, curses.color_pair(3) | curses.A_BOLD)
    colhdr = (f" {'sel':>3} {'#':>3}  {'BSSID':<18} {'CH':>3} "
              f"{'PWR':>4}  {'ENC':<8} ESSID")
    _hline(stdscr, 1, colhdr, w, curses.A_UNDERLINE)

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

    if not aps:
        with contextlib.suppress(curses.error):
            stdscr.addnstr(_TOP, 2, "Waiting for networks... "
                           "(is airodump-ng writing this CSV?)", max(0, w - 4),
                           curses.color_pair(4))

    foot1 = (f" {len(aps)} APs  ·  {len(selected)} selected   "
             f"[Space/click] toggle  [a] all  [c] clear  [r] refresh")
    foot2 = " [Enter] proceed with selected   [q/Esc] quit"
    _hline(stdscr, h - 2, foot1, w, curses.color_pair(4))
    _hline(stdscr, h - 1, foot2, w, curses.color_pair(4))
    stdscr.refresh()
    return start


def _run_ui(stdscr: curses.window, csv_path: str,
            refresh: float) -> list[AP] | None:
    curses.curs_set(0)
    curses.use_default_colors()
    with contextlib.suppress(curses.error):
        curses.mousemask(_MOUSE_TOGGLE)
    stdscr.nodelay(True)
    stdscr.timeout(_POLL_MS)          # poll input often; CSV reload is gated below
    _init_colors()

    aps: list[AP] = _load(csv_path)
    selected: set[str] = set()        # BSSIDs
    cursor = 0
    start = 0
    last_load = 0.0
    last_mtime = -2.0
    dirty = True

    while True:
        now = time.time()
        if now - last_load >= refresh:
            last_load = now
            mtime = _mtime(csv_path)
            if mtime != last_mtime:    # reparse only when the file really changed
                last_mtime = mtime
                if fresh := _load(csv_path):
                    aps = fresh
                    dirty = True
        if aps:
            cursor = max(0, min(cursor, len(aps) - 1))

        if dirty:
            start = _draw(stdscr, aps, selected, cursor)
            dirty = False

        # Drain the whole input queue this frame, then redraw once. Processing
        # one event per redraw is what let mouse-motion events starve keystrokes.
        try:
            ch = stdscr.getch()
        except KeyboardInterrupt:
            return None
        if ch == -1:
            continue                   # idle: no redraw, no busy loop
        while ch != -1:
            if ch in (ord("q"), 27):                   # q or Esc
                return None
            elif ch in (curses.KEY_DOWN, ord("j")):
                cursor = min(len(aps) - 1, cursor + 1) if aps else 0
            elif ch in (curses.KEY_UP, ord("k")):
                cursor = max(0, cursor - 1)
            elif ch == ord(" ") and aps:
                _toggle(selected, aps[cursor].bssid)
            elif ch == ord("a"):
                selected.update(ap.bssid for ap in aps)
            elif ch == ord("c"):
                selected.clear()
            elif ch == ord("r"):
                last_load = 0.0
                last_mtime = -2.0                      # force a reparse next tick
            elif ch in (curses.KEY_ENTER, 10, 13):
                if selected:
                    return [ap for ap in aps if ap.bssid in selected]
            elif ch == curses.KEY_MOUSE:
                with contextlib.suppress(curses.error):
                    _id, _mx, my, _z, bstate = curses.getmouse()
                    row = start + (my - _TOP)
                    if 0 <= row < len(aps):
                        cursor = row
                        if bstate & _MOUSE_TOGGLE:
                            _toggle(selected, aps[row].bssid)
            ch = stdscr.getch()
        dirty = True


def select_targets(csv_path: str, refresh: float = 2.0) -> list[AP]:
    """Run the live curses selector and return the chosen APs (possibly empty).
    Wraps curses setup/teardown so the caller gets a plain list back."""
    selected = curses.wrapper(_run_ui, csv_path, refresh)
    return selected or []
