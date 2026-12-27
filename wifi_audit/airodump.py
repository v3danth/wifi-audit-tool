"""Run airodump-ng to produce and refresh a scan CSV. I/O edge."""
from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from .capture import AircrackMissing

__all__ = ["csv_path", "start_background_scan", "run_foreground_scan"]

logger = logging.getLogger(__name__)

# airodump-ng appends "-01" to the first capture with a given prefix.
_FIRST_CAPTURE_SUFFIX = "-01.csv"


def csv_path(prefix: str) -> Path:
    """Where airodump-ng writes the CSV for a given -w prefix."""
    return Path(f"{prefix}{_FIRST_CAPTURE_SUFFIX}")


def _airodump(*args: str, background: bool) -> subprocess.Popen[bytes]:
    """Start airodump-ng, raising AircrackMissing if the suite is absent.

    When `background` is True its own display is suppressed AND it is detached
    from the terminal: stdin goes to /dev/null and it runs in its own session,
    so it cannot steal the keystrokes meant for the TUI selector or react to
    Ctrl-C. The CSV is still written."""
    cmd = ["airodump-ng", *args]
    sink = subprocess.DEVNULL if background else None
    try:
        return subprocess.Popen(
            cmd, stdout=sink, stderr=sink,
            stdin=subprocess.DEVNULL if background else None,
            start_new_session=background)
    except FileNotFoundError as exc:
        raise AircrackMissing("airodump-ng not found; run ./install.sh") from exc


def start_background_scan(monitor_iface: str, prefix: str,
                          write_interval: int = 1) -> subprocess.Popen[bytes]:
    """Launch a channel-hopping scan in the background, refreshing the CSV every
    `write_interval` seconds. Caller must terminate the returned process."""
    logger.info("scanning in the background on %s (CSV: %s)",
                monitor_iface, csv_path(prefix))
    return _airodump(
        "-w", prefix, "--output-format", "csv",
        "--write-interval", str(write_interval), monitor_iface,
        background=True,
    )


def run_foreground_scan(monitor_iface: str, prefix: str, seconds: int) -> Path:
    """Run a scan with airodump-ng's native live display until `seconds` elapse
    (or Ctrl-C if seconds <= 0), then return the CSV path."""
    proc = _airodump("-w", prefix, "--output-format", "csv", monitor_iface,
                     background=False)
    try:
        proc.wait(timeout=seconds if seconds > 0 else None)
    except subprocess.TimeoutExpired:
        proc.terminate()
    except KeyboardInterrupt:
        proc.terminate()
    return csv_path(prefix)
