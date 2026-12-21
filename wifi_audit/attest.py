"""In-scope attestation and its audit-trail log.

Selecting networks to attack is the operator's assertion that each is inside a
written, authorized engagement scope. This records that assertion with a
timestamp, as evidence the run was deliberate and scoped.
"""
from __future__ import annotations

import datetime as dt
import getpass
import logging
from collections.abc import Callable, Sequence
from pathlib import Path

from .scan import AP

__all__ = ["CONFIRM_PHRASE", "log_selection", "confirm_scope"]

logger = logging.getLogger(__name__)

CONFIRM_PHRASE = "I am authorized"


def log_selection(selected: Sequence[AP], log_path: str | Path) -> None:
    """Append the selected targets and a timestamp to the audit-trail log."""
    stamp = dt.datetime.now().isoformat(timespec="seconds")
    lines = [f"\n=== {stamp}  operator={getpass.getuser()} ==="]
    lines += [f"  {ap.bssid}  ch{ap.channel}  {ap.essid}" for ap in selected]
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    logger.info("Logged %d target(s) to %s", len(selected), log_path)


def confirm_scope(selected: Sequence[AP], log_path: str | Path,
                  prompt: Callable[[str], str] = input) -> bool:
    """Show the selection, require the confirm phrase, and log it. Returns True
    to proceed. `prompt` is injectable so the step can be tested."""
    print("You selected the following target(s):")
    for ap in selected:
        print(f"   - {ap.essid}  ({ap.bssid})")
    if len(selected) > 1:
        print(f"\nThat is {len(selected)} networks. Each must be inside your "
              "written, authorized engagement scope. A network merely appearing "
              "in your scan (a tenant, neighbor or personal hotspot) is NOT in "
              "scope just because it is detectable.")
    reply = prompt(f'\nType "{CONFIRM_PHRASE}" to confirm and log this selection: ')
    if reply.strip() != CONFIRM_PHRASE:
        logger.warning("Scope not confirmed; nothing was targeted.")
        return False
    log_selection(selected, log_path)
    return True
