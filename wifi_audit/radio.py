"""Monitor-mode control via airmon-ng and iw. Requires root at runtime.

This is an I/O edge (it shells out). The output parsing is kept pure in
`parse_iface_types` so it can be tested without hardware.
"""
from __future__ import annotations

import logging
import subprocess
from pathlib import Path

__all__ = [
    "MonitorError", "parse_iface_types", "monitor_interfaces",
    "start_monitor", "stop_monitor", "release_interface", "restore_interface",
    "restore_networking", "interface_exists", "usb_autosuspend_on",
]

logger = logging.getLogger(__name__)

# Linux exposes each NIC's runtime-PM setting here; 'auto' means the kernel may
# suspend the device when idle, which flaky USB Wi-Fi adapters do not survive.
_NET_SYSFS = Path("/sys/class/net")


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


def interface_exists(iface: str) -> bool:
    """Whether `iface` is currently present. A USB adapter can vanish mid-run on
    a driver reset or power-management drop (the kernel then reports 'No such
    device'); detecting that lets the caller stop with a clear message instead
    of hammering a dead interface."""
    try:
        return iface in _iw_dev_types()
    except MonitorError:
        return False


def usb_autosuspend_on(iface: str) -> bool:
    """True if `iface`'s backing device has USB autosuspend enabled
    (power/control = 'auto'), the usual reason a USB Wi-Fi adapter drops out
    mid-capture ('No such device'). False if it is 'on', not a USB device, or the
    setting cannot be read -- this is only a best-effort warning, never a gate."""
    control = _NET_SYSFS / iface / "device" / "power" / "control"
    try:
        return control.read_text().strip() == "auto"
    except OSError:
        return False


def _airmon(*args: str) -> None:
    """Run airmon-ng, raising MonitorError if the suite is missing."""
    try:
        subprocess.run(["airmon-ng", *args], check=False)
    except FileNotFoundError as exc:
        raise MonitorError("airmon-ng not found; run ./install.sh") from exc


def _nmcli(*args: str) -> bool:
    """Run an nmcli command, returning True if it ran and succeeded. False means
    nmcli is absent or NetworkManager rejected it (caller falls back)."""
    try:
        result = subprocess.run(["nmcli", *args], capture_output=True, text=True)
    except FileNotFoundError:
        return False
    return result.returncode == 0


def release_interface(iface: str) -> str:
    """Free `iface` for monitor mode, keeping other NICs online where possible.

    Prefer telling NetworkManager to stop managing just this interface, so a
    second (built-in) card stays connected. Only if nmcli is unavailable fall
    back to airmon-ng's global `check kill`, which drops all Wi-Fi. Returns the
    strategy used, which restore_interface needs to undo it symmetrically."""
    if _nmcli("device", "set", iface, "managed", "no"):
        logger.info("released %s from NetworkManager (other Wi-Fi stays up)", iface)
        return "nmcli"
    logger.info("nmcli unavailable; stopping interfering services globally "
                "(airmon-ng check kill) -- this drops all Wi-Fi")
    _airmon("check", "kill")
    return "global"


def restore_interface(iface: str, strategy: str) -> None:
    """Undo release_interface: hand `iface` back to NetworkManager, or restart
    NetworkManager if the global fallback was used."""
    if strategy == "nmcli":
        _nmcli("device", "set", iface, "managed", "yes")
        logger.info("returned %s to NetworkManager", iface)
    elif strategy == "global":
        restore_networking()


def _pick_monitor(iface: str, before: set[str], after: dict[str, str]) -> str | None:
    """Name of the monitor interface after airmon-ng ran, or None if none appeared."""
    monitors = {name for name, mode in after.items() if mode == "monitor"}
    created = monitors - before
    if created:
        return sorted(created)[0]
    if f"{iface}mon" in after:
        return f"{iface}mon"
    if after.get(iface) == "monitor":
        return iface
    return sorted(monitors)[0] if monitors else None


def start_monitor(iface: str, kill_interfering: bool = True) -> tuple[str, str]:
    """Enable monitor mode on `iface`, returning (monitor interface, strategy).

    The interface is checked BEFORE anything is stopped, so a wrong name never
    leaves Wi-Fi dead. By default only this interface is freed from
    NetworkManager, so a second (built-in) card keeps its connection. The
    strategy is passed back for restore_interface to undo. If monitor mode
    cannot be enabled, the release is undone before the error is raised."""
    present = _iw_dev_types()
    if iface not in present:
        available = ", ".join(sorted(present)) or "none"
        raise MonitorError(
            f"interface {iface!r} not found (available: {available}). "
            "If you expected wlan0, the RTL8821AU driver is not installed "
            "(run ./install.sh); otherwise pass --iface wlp5s0."
        )

    before = monitor_interfaces()
    strategy = "none"
    if kill_interfering:
        strategy = release_interface(iface)
    logger.info("enabling monitor mode on %s", iface)
    _airmon("start", iface)

    monitor = _pick_monitor(iface, before, _iw_dev_types())
    if monitor is None:
        if strategy != "none":
            logger.info("monitor mode failed; restoring networking so Wi-Fi returns")
            restore_interface(iface, strategy)
        raise MonitorError(
            f"could not enable monitor mode on {iface}; the Intel iwlwifi driver "
            "often refuses it. Use the RTL8821AU USB adapter."
        )
    logger.info("monitor interface ready: %s", monitor)
    return monitor, strategy


def stop_monitor(monitor_iface: str) -> None:
    """Take an interface out of monitor mode."""
    logger.info("disabling monitor mode on %s", monitor_iface)
    _airmon("stop", monitor_iface)


def restore_networking() -> None:
    """Bring normal Wi-Fi back after a monitor-mode session."""
    logger.info("restarting NetworkManager")
    subprocess.run(["systemctl", "restart", "NetworkManager"], check=False)
