"""Command line for wifi-audit: build wordlists and run scoped target audits.

The library does the work; this module only parses arguments and wires calls
together. Diagnostics go to stderr via logging; the wordlist result goes to
stdout so it can be piped into aircrack-ng.
"""
from __future__ import annotations

import argparse
import contextlib
import logging
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO

from . import __version__, airodump, attest, capture, picker, radio, scan, tui
from .capture import AircrackMissing
from .phone_numbers import MissingDependency
from .radio import MonitorError
from .wordlist import WordlistSpec, build

logger = logging.getLogger(__name__)

_EPILOG = """\
examples:
  wifi-audit wordlist --defaults --ssid HomeWiFi --mangle -o wl.txt
  wifi-audit wordlist --region IN --start 9876543210 --count 1000 -o wl.txt
  wifi-audit wordlist --digits 8 --digit-prefix 98 -o - | aircrack-ng -w - cap-01.cap
  wifi-audit scan --iface wlan0                                   # needs sudo
  wifi-audit auto --iface wlan0 --wordlist wl.txt --deauth 5      # end to end, sudo
  wifi-audit pick scan-01.csv --iface wlan0mon --wordlist wl.txt --deauth 5
  wifi-audit tui  scan-01.csv --iface wlan0mon --wordlist wl.txt

scan and auto drive airmon-ng/airodump-ng and need root; run them via sudo (or
./run.sh, which elevates them for you).

Authorized engagements only: test only networks you own or are explicitly,
contractually authorized in writing to test. You are responsible for scope.
"""


def _add_audit_args(sub: argparse.ArgumentParser) -> None:
    """Flags shared by the pick and tui subcommands."""
    sub.add_argument("csv", help="airodump-ng CSV from your scan")
    sub.add_argument("--iface", default="wlan0mon",
                     help="monitor interface for capture/injection")
    sub.add_argument("--wordlist", required=True, help="wordlist for aircrack-ng")
    sub.add_argument("--seconds", type=int, default=60,
                     help="capture window per AP (default 60)")
    sub.add_argument("--deauth", type=int, default=0,
                     help="deauth frames to force a handshake (injection adapter)")
    sub.add_argument("--log", default="scope_attestation.log",
                     help="audit-trail log file")
    sub.add_argument("--dry-run", action="store_true",
                     help="select and log only; do not capture or crack")


def build_parser() -> argparse.ArgumentParser:
    """The full argument parser, with one subparser per command."""
    parser = argparse.ArgumentParser(
        prog="wifi-audit", description=__doc__, epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    wl = sub.add_parser("wordlist", help="generate a WPA2 candidate wordlist")
    wl.add_argument("--region", default="US",
                    help="ISO region for phone numbers (US, IN, GB, ...)")
    wl.add_argument("--start", type=int, help="first national phone number")
    wl.add_argument("--count", type=int, default=1,
                    help="consecutive phone numbers to expand (default 1)")
    wl.add_argument("--defaults", action="store_true",
                    help="include common weak and router/vendor default keys")
    wl.add_argument("--ssid", action="append", default=[], metavar="NAME",
                    help="add candidates from a Wi-Fi name (repeatable)")
    wl.add_argument("--bssid", action="append", default=[], metavar="MAC",
                    help="derive MAC-based default keys from a BSSID (repeatable)")
    wl.add_argument("--hex-style", action="store_true",
                    help="add uppercase-hex factory-key shapes")
    wl.add_argument("--digits", type=int, metavar="N",
                    help="all N-digit numeric router keys (8=100M; stream with -o -)")
    wl.add_argument("--digit-prefix", default="",
                    help="fix leading digits for --digits to shrink the space")
    wl.add_argument("--phone-prefix", metavar="DIGITS",
                    help="sweep ALL valid phone numbers under this prefix "
                         "(with --region); e.g. --region IN --phone-prefix 98765")
    wl.add_argument("--all-phones", action="store_true",
                    help="sweep EVERY valid number in the region (no prefix); "
                         "huge and slow -- prefer --phone-prefix")
    wl.add_argument("--phone-length", type=int, metavar="N",
                    help="national-number length for --phone-prefix "
                         "(default: inferred from the region)")
    wl.add_argument("--mangle", action="store_true",
                    help="add case/leetspeak/suffix format variants")
    wl.add_argument("-o", "--out", default="phone_wordlist.txt",
                    help="output file, or '-' for stdout")

    pick = sub.add_parser("pick", help="select targets from a scan and audit them")
    _add_audit_args(pick)

    live = sub.add_parser("tui", help="live ntop-style click/keyboard selector")
    _add_audit_args(live)
    live.add_argument("--refresh", type=float, default=2.0,
                      help="seconds between live CSV reloads (default 2)")

    scn = sub.add_parser("scan", help="enable monitor mode and scan (sudo)")
    scn.add_argument("--iface", default="wlan0",
                     help="wireless interface to put into monitor mode")
    scn.add_argument("--seconds", type=int, default=0,
                     help="scan duration; 0 means until Ctrl-C (default 0)")
    scn.add_argument("--prefix", default="scan", help="CSV filename prefix")
    scn.add_argument("--no-kill", action="store_true",
                     help="do not stop NetworkManager/wpa_supplicant")
    scn.add_argument("--keep-monitor", action="store_true",
                     help="leave the card in monitor mode when done")

    au = sub.add_parser("auto", help="monitor, scan, select, capture and crack (sudo)")
    au.add_argument("--iface", default="wlan0",
                    help="wireless interface to put into monitor mode")
    au.add_argument("--wordlist", required=True, help="wordlist for aircrack-ng")
    au.add_argument("--prefix", default="scan", help="scan CSV filename prefix")
    au.add_argument("--seconds", type=int, default=60,
                    help="capture window per selected AP (default 60)")
    au.add_argument("--deauth", type=int, default=0,
                    help="deauth frames to force a handshake (injection adapter)")
    au.add_argument("--refresh", type=float, default=2.0,
                    help="seconds between live selector reloads (default 2)")
    au.add_argument("--managed", action="store_true",
                    help="use the text picker instead of the live TUI")
    au.add_argument("--log", default="scope_attestation.log",
                    help="audit-trail log file")
    au.add_argument("--dry-run", action="store_true",
                    help="select and log only; do not capture or crack")
    au.add_argument("--no-kill", action="store_true",
                    help="do not stop NetworkManager/wpa_supplicant")
    au.add_argument("--keep-monitor", action="store_true",
                    help="leave the card in monitor mode when done")

    return parser


def _spec_from_args(args: argparse.Namespace) -> WordlistSpec:
    """Turn parsed wordlist arguments into a WordlistSpec."""
    phone_prefix = args.phone_prefix
    if args.all_phones and phone_prefix is None:
        phone_prefix = ""  # empty prefix == sweep the whole region
    return WordlistSpec(
        region=args.region, start=args.start, count=args.count,
        defaults=args.defaults, ssids=tuple(args.ssid), bssids=tuple(args.bssid),
        hex_style=args.hex_style, digits=args.digits,
        digit_prefix=args.digit_prefix, phone_prefix=phone_prefix,
        phone_length=args.phone_length, mangle=args.mangle,
    )


def cmd_wordlist(args: argparse.Namespace) -> int:
    """Generate a wordlist to a file or stdout."""
    spec = _spec_from_args(args)
    if not spec.requests_anything():
        logger.error("nothing to generate: pass --start, --phone-prefix, "
                     "--defaults, --ssid, --bssid, --hex-style and/or --digits")
        return 2

    if spec.phone_prefix is not None and len(spec.phone_prefix) <= 4:
        logger.warning("sweeping phone numbers under a %d-digit prefix is very "
                       "large and slow; each number is validated one by one.",
                       len(spec.phone_prefix))

    to_stdout = args.out == "-"
    # Sink may be stdout, so it is closed in the finally below, not via `with`.
    sink: IO[str] = sys.stdout if to_stdout else Path(args.out).open("w")  # noqa: SIM115
    written = 0
    try:
        for candidate in build(spec):
            sink.write(candidate + "\n")
            written += 1
    except (MissingDependency, ValueError) as exc:
        logger.error("%s", exc)
        return 1
    finally:
        if not to_stdout:
            sink.close()

    if not to_stdout:
        logger.info("Wrote %d candidates to %s", written, args.out)
        logger.info("Use against an AUTHORIZED, in-scope capture only.")
        if args.digits and args.digits >= 8 and not args.digit_prefix:
            logger.warning("A %d-digit numeric space is huge; prefer '-o -' to "
                           "pipe into aircrack-ng, or --digit-prefix.", args.digits)
    return 0


def _run_audit(selected: Sequence[scan.AP], args: argparse.Namespace) -> int:
    """Attest the selection, then capture and crack each target."""
    if not selected:
        logger.info("Nothing selected.")
        return 0
    if not attest.confirm_scope(selected, args.log):
        return 0
    if args.dry_run:
        logger.info("Dry run: selection logged, no capture performed.")
        return 0
    try:
        for ap in selected:
            capture.capture_and_crack(ap, args.iface, args.wordlist,
                                      args.seconds, args.deauth)
    except AircrackMissing as exc:
        logger.error("%s", exc)
        return 1
    return 0


def cmd_pick(args: argparse.Namespace) -> int:
    """Text-mode target selection and audit."""
    try:
        aps = scan.parse_scan(args.csv)
    except FileNotFoundError:
        logger.error("scan file not found: %s", args.csv)
        return 1
    if not aps:
        logger.error("no access points in %s", args.csv)
        return 1
    return _run_audit(picker.select_targets(aps), args)


def cmd_tui(args: argparse.Namespace) -> int:
    """Live curses target selection and audit."""
    return _run_audit(tui.select_targets(args.csv, args.refresh), args)


def _teardown(monitor: str, keep_monitor: bool) -> None:
    """Return the card to normal unless the user asked to keep monitor mode."""
    if keep_monitor:
        logger.info("leaving %s in monitor mode (--keep-monitor)", monitor)
        return
    radio.stop_monitor(monitor)
    radio.restore_networking()


def cmd_scan(args: argparse.Namespace) -> int:
    """Enable monitor mode and run a scan, writing a CSV. Needs root."""
    try:
        monitor = radio.start_monitor(args.iface, kill_interfering=not args.no_kill)
    except MonitorError as exc:
        logger.error("%s", exc)
        return 1
    try:
        csv = airodump.run_foreground_scan(monitor, args.prefix, args.seconds)
    except AircrackMissing as exc:
        logger.error("%s", exc)
        return 1
    finally:
        _teardown(monitor, args.keep_monitor)
    logger.info("scan written to %s", csv)
    print(csv)
    return 0


def cmd_auto(args: argparse.Namespace) -> int:
    """One command: monitor, background scan, select, capture and crack. Root."""
    try:
        monitor = radio.start_monitor(args.iface, kill_interfering=not args.no_kill)
    except MonitorError as exc:
        logger.error("%s", exc)
        return 1

    scanner: subprocess.Popen[bytes] | None = None
    try:
        scanner = airodump.start_background_scan(monitor, args.prefix)
        csv = str(airodump.csv_path(args.prefix))
        logger.info("Scanning... choose targets when they appear.")
        if args.managed:
            selected = _select_managed(csv, args.refresh)
        else:
            selected = tui.select_targets(csv, args.refresh)
        scanner.terminate()
        scanner = None
        args.iface = monitor  # capture runs on the monitor interface
        return _run_audit(selected, args)
    except AircrackMissing as exc:
        logger.error("%s", exc)
        return 1
    finally:
        if scanner is not None:
            scanner.terminate()
        _teardown(monitor, args.keep_monitor)


def _select_managed(csv: str, refresh: float) -> list[scan.AP]:
    """Wait for the background scan to find APs, then use the text picker."""
    for _ in range(int(max(refresh, 1)) * 5):
        with contextlib.suppress(FileNotFoundError):
            if aps := scan.parse_scan(csv):
                return picker.select_targets(aps)
        time.sleep(1)
    logger.info("no access points found during the scan.")
    return []


_COMMANDS = {
    "wordlist": cmd_wordlist, "pick": cmd_pick, "tui": cmd_tui,
    "scan": cmd_scan, "auto": cmd_auto,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: parse arguments and run the chosen command."""
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return _COMMANDS[args.command](args)
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
