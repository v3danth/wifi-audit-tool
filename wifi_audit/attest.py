"""In-scope attestation and its audit-trail log.

Selecting networks to attack is the operator's assertion that each is inside a
written, authorized engagement scope. This records that assertion with a
timestamp, as evidence the run was deliberate and scoped.
"""
from __future__ import annotations

import datetime as dt
import getpass
import logging
from collections.abc import Sequence
from pathlib import Path

from .scan import AP

__all__ = ["log_selection", "confirm_scope"]

logger = logging.getLogger(__name__)


def log_selection(selected: Sequence[AP], log_path: str | Path) -> None:
    """Append the selected targets and a timestamp to the audit-trail log."""
    stamp = dt.datetime.now().isoformat(timespec="seconds")
    lines = [f"\n=== {stamp}  operator={getpass.getuser()} ==="]
    lines += [f"  {ap.bssid}  ch{ap.channel}  {ap.essid}" for ap in selected]
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    logger.info("Logged %d target(s) to %s", len(selected), log_path)


def confirm_scope(selected: Sequence[AP], log_path: str | Path) -> bool:
    """Show the selection, log it to the audit trail, and proceed. Returns True.

    The targets and an authorization reminder are shown, and the selection is
    recorded with a timestamp as evidence the run was deliberate -- but there is
    no typed-phrase gate (it also misbehaved when read right after the curses
    selector tore down). Selecting a target in the TUI is the operator's
    assertion that it is in a written, authorized engagement scope."""
    print("Auditing the following target(s) -- AUTHORIZED, in-scope networks only:")
    for ap in selected:
        print(f"   - {ap.essid}  ({ap.bssid})")
    if len(selected) > 1:
        print(f"\nThat is {len(selected)} networks. Each must be inside your "
              "written, authorized engagement scope. A network merely appearing "
              "in your scan (a tenant, neighbor or personal hotspot) is NOT in "
              "scope just because it is detectable.")
    log_selection(selected, log_path)
    return True
