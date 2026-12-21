"""Monitor-mode control via airmon-ng and iw. Requires root at runtime.

This is an I/O edge (it shells out). The output parsing is kept pure in
`parse_iface_types` so it can be tested without hardware.
"""
from __future__ import annotations

import logging
import subprocess

__all__ = [
    "MonitorError", "parse_iface_types", "monitor_interfaces",
    "start_monitor", "stop_monitor", "restore_networking",
]

logger = logging.getLogger(__name__)


class MonitorError(RuntimeError):
    """Raised when monitor mode cannot be set up (missing tool or no device)."""


def parse_iface_types(iw_dev_output: str) -> dict[str, str]:
    """Map interface name -> mode ('managed'/'monitor'/...) from `iw dev`."""
    types: dict[str, str] = {}
    name: str | None = None
    for line in iw_dev_output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Interface "):
            name = stripped.split(None, 1)[1]
        elif stripped.startswith("type ") and name is not None:
            types[name] = stripped.split(None, 1)[1]
            name = None
    return types


def _iw_dev_types() -> dict[str, str]:
    """Current interface -> mode, via `iw dev`."""
    try:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True, check=True)
    except FileNotFoundError as exc:
        raise MonitorError("iw not found; install it (apt install iw)") from exc
    return parse_iface_types(result.stdout)


def monitor_interfaces() -> set[str]:
    """Names of interfaces currently in monitor mode."""
    return {name for name, mode in _iw_dev_types().items() if mode == "monitor"}


def _airmon(*args: str) -> None:
    """Run airmon-ng, raising MonitorError if the suite is missing."""
    try:
        subprocess.run(["airmon-ng", *args], check=False)
    except FileNotFoundError as exc:
        raise MonitorError("airmon-ng not found; run ./install.sh") from exc


def start_monitor(iface: str, kill_interfering: bool = True) -> str:
    """Enable monitor mode on `iface` and return the monitor interface name.

    Optionally stops services (NetworkManager, wpa_supplicant) that break
    monitor mode; this drops normal Wi-Fi until restore_networking() runs."""
    before = monitor_interfaces()
    if kill_interfering:
        logger.info("stopping interfering services (airmon-ng check kill)")
        _airmon("check", "kill")
    logger.info("enabling monitor mode on %s", iface)
    _airmon("start", iface)

    after = _iw_dev_types()
    monitors = {name for name, mode in after.items() if mode == "monitor"}
    created = monitors - before
    if created:
        monitor = sorted(created)[0]
    elif f"{iface}mon" in after:
        monitor = f"{iface}mon"
    elif after.get(iface) == "monitor":
        monitor = iface
    elif monitors:
        monitor = sorted(monitors)[0]
    else:
        raise MonitorError(
            f"could not enable monitor mode on {iface}; the Intel iwlwifi driver "
            "often refuses it. Use the RTL8821AU USB adapter."
        )
    logger.info("monitor interface ready: %s", monitor)
    return monitor


def stop_monitor(monitor_iface: str) -> None:
    """Take an interface out of monitor mode."""
    logger.info("disabling monitor mode on %s", monitor_iface)
    _airmon("stop", monitor_iface)


def restore_networking() -> None:
    """Bring normal Wi-Fi back after a monitor-mode session."""
    logger.info("restarting NetworkManager")
    subprocess.run(["systemctl", "restart", "NetworkManager"], check=False)
