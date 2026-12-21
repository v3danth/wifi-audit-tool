"""Text-mode target selection: show the scanned APs and read a selection."""
from __future__ import annotations

from collections.abc import Callable, Sequence

from .scan import AP

__all__ = ["parse_selection", "format_table", "select_targets"]

_SELECT_ALL = frozenset({"all", "*"})


def parse_selection(text: str, count: int) -> list[int]:
    """Turn '1,3,5-7' or 'all' into sorted 1-based indices within range."""
    text = text.strip().lower()
    if text in _SELECT_ALL:
        return list(range(1, count + 1))
    picked: set[int] = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            low, high = part.split("-", 1)
            picked.update(range(int(low), int(high) + 1))
        else:
            picked.add(int(part))
    return sorted(index for index in picked if 1 <= index <= count)


def format_table(aps: Sequence[AP]) -> str:
    """A numbered table of access points, one per line."""
    header = f"{'#':>3}  {'BSSID':<18} {'CH':>3} {'PWR':>4}  {'ENC':<10} ESSID"
    rule = "-" * 70
    rows = [
        f"{i:>3}  {ap.bssid:<18} {ap.channel:>3} {ap.power:>4}  "
        f"{ap.privacy:<10} {ap.essid}"
        for i, ap in enumerate(aps, 1)
    ]
    return "\n".join([header, rule, *rows])


def select_targets(aps: Sequence[AP], prompt: Callable[[str], str] = input) -> list[AP]:
    """Show the APs and return the ones the operator selects (possibly empty)."""
    print(format_table(aps))
    reply = prompt("\nSelect targets (e.g. 1,3,5-7 or 'all'), or 'q' to quit: ")
    if reply.strip().lower() in ("q", "quit", ""):
        return []
    return [aps[i - 1] for i in parse_selection(reply, len(aps))]
