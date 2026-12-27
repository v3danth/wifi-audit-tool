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
import time

from .scan import AP, parse_scan

__all__ = ["select_targets"]


def _load(csv_path: str) -> list[AP]:
    """Load APs from the live CSV, or an empty list if it is not there yet."""
    try:
        return parse_scan(csv_path)
    except FileNotFoundError:
        return []


def _hline(win: curses.window, y: int, text: str, w: int, attr: int) -> None:
    """Draw a full-width line, tolerating curses' bottom-right-corner quirk:
    writing the screen's last cell leaves the cursor unable to advance and
    raises ERR, which must not crash the selector (it happens on the footer row
    and on any resize). The visible line is still drawn."""
    with contextlib.suppress(curses.error):
        win.addnstr(y, 0, text.ljust(w), w, attr)


def _run_ui(stdscr: curses.window, csv_path: str,
            refresh: float) -> list[AP] | None:
    curses.curs_set(0)
    curses.use_default_colors()
    with contextlib.suppress(curses.error):
        curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
    stdscr.nodelay(True)
    stdscr.timeout(int(refresh * 1000))

    if curses.has_colors():
        curses.start_color()
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)   # cursor row
        curses.init_pair(2, curses.COLOR_GREEN, -1)                  # selected mark
        curses.init_pair(3, curses.COLOR_CYAN, -1)                   # header
        curses.init_pair(4, curses.COLOR_YELLOW, -1)                 # footer/warn

    aps: list[AP] = _load(csv_path)
    selected: set[str] = set()      # BSSIDs
    cursor = 0
    last_load = 0.0
    header_rows = 3                  # title + column header + blank
    TOP = header_rows

    while True:
        now = time.time()
        if now - last_load >= refresh:
            fresh = _load(csv_path)
            if fresh:
                aps = fresh
            last_load = now
        if aps:
            cursor = max(0, min(cursor, len(aps) - 1))

        stdscr.erase()
        h, w = stdscr.getmaxyx()

        title = " wifi-audit  ·  live target selector  (AUTHORIZED networks only) "
        _hline(stdscr, 0, title, w, curses.color_pair(3) | curses.A_BOLD)
        colhdr = (f" {'sel':>3} {'#':>3}  {'BSSID':<18} {'CH':>3} "
                  f"{'PWR':>4}  {'ENC':<8} ESSID")
        _hline(stdscr, 1, colhdr, w, curses.A_UNDERLINE)

        visible = h - TOP - 2
        start = max(0, cursor - visible + 1) if cursor >= visible else 0
        for i in range(start, min(len(aps), start + visible)):
            ap = aps[i]
            y = TOP + (i - start)
            mark = "[x]" if ap.bssid in selected else "[ ]"
            line = (f" {mark:>3} {i + 1:>3}  {ap.bssid:<18} {ap.channel:>3} "
                    f"{ap.power:>4}  {ap.privacy:<8} {ap.essid}")
            attr = curses.A_NORMAL
            if i == cursor:
                attr = curses.color_pair(1) | curses.A_BOLD
            elif ap.bssid in selected:
                attr = curses.color_pair(2)
            _hline(stdscr, y, line, w, attr)

        if not aps:
            with contextlib.suppress(curses.error):
                stdscr.addnstr(TOP, 2, "Waiting for networks... "
                               "(is airodump-ng writing this CSV?)", max(0, w - 4),
                               curses.color_pair(4))

        foot1 = (f" {len(aps)} APs  ·  {len(selected)} selected   "
                 f"[Space/click] toggle  [a] all  [c] clear  [r] refresh")
        foot2 = " [Enter] proceed with selected   [q/Esc] quit"
        _hline(stdscr, h - 2, foot1, w, curses.color_pair(4))
        _hline(stdscr, h - 1, foot2, w, curses.color_pair(4))
        stdscr.refresh()

        try:
            ch = stdscr.getch()
        except KeyboardInterrupt:
            return None
        if ch == -1:
            continue
        if ch in (ord("q"), 27):                       # q or Esc
            return None
        elif ch in (curses.KEY_DOWN, ord("j")):
            cursor = min(len(aps) - 1, cursor + 1) if aps else 0
        elif ch in (curses.KEY_UP, ord("k")):
            cursor = max(0, cursor - 1)
        elif ch == ord(" "):
            if aps:
                b = aps[cursor].bssid
                selected.discard(b) if b in selected else selected.add(b)
        elif ch == ord("a"):
            selected.update(ap.bssid for ap in aps)
        elif ch == ord("c"):
            selected.clear()
        elif ch == ord("r"):
            last_load = 0.0
        elif ch in (curses.KEY_ENTER, 10, 13):
            if selected:
                return [ap for ap in aps if ap.bssid in selected]
        elif ch == curses.KEY_MOUSE:
            try:
                _id, mx, my, _z, bstate = curses.getmouse()
            except curses.error:
                continue
            row = start + (my - TOP)
            if 0 <= row < len(aps):
                cursor = row
                if bstate & (curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED):
                    b = aps[row].bssid
                    selected.discard(b) if b in selected else selected.add(b)


def select_targets(csv_path: str, refresh: float = 2.0) -> list[AP]:
    """Run the live curses selector and return the chosen APs (possibly empty).
    Wraps curses setup/teardown so the caller gets a plain list back."""
    selected = curses.wrapper(_run_ui, csv_path, refresh)
    return selected or []
