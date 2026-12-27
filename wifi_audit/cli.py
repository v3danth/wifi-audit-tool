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
from dataclasses import replace
from pathlib import Path
from typing import IO

from . import __version__, airodump, attest, capture, picker, radio, scan, tui
from .capture import AircrackMissing
from .phone_numbers import MissingDependency
from .radio import MonitorError
from .remote_wordlist import RemoteWordlistError
from .wordlist import WordlistSpec, build

logger = logging.getLogger(__name__)

# The operator's RTL8821AU USB adapter (injection-capable); the Intel iwlwifi
# card usually refuses monitor mode. Override with --iface on any host.
_DEFAULT_ADAPTER = "wlx2887bac7faa3"
_DEFAULT_DEAUTH = 5  # frames sent by default to force a handshake

_EPILOG = """\
examples:
  wifi-audit wordlist --defaults --ssid HomeWiFi --mangle -o wl.txt
  wifi-audit wordlist --region IN --start 9876543210 --count 1000 -o wl.txt
  wifi-audit wordlist --digits 8 --digit-prefix 98 -o - | aircrack-ng -w - cap-01.cap
  wifi-audit scan --iface wlan0                                   # needs sudo
  wifi-audit auto --iface wlan0 --wordlist wl.txt --deauth 5      # end to end, sudo
  wifi-audit auto --iface wlan0 --defaults --github-common \\
                  --region IN --phone-prefix 98765 --deauth 5     # builds the list inline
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
    sub.add_argument("--deauth", type=int, default=_DEFAULT_DEAUTH,
                     help=f"deauth frames to force a handshake "
                          f"(injection adapter; default {_DEFAULT_DEAUTH}, 0 to disable)")
    sub.add_argument("--hashcat", action="store_true",
                     help="crack on GPU with hashcat mode 22000 "
                          "(needs hashcat + hcxtools; falls back to aircrack-ng)")
    sub.add_argument("--pmkid", action="store_true",
                     help="clientless PMKID capture (hcxdumptool) instead of a "
                          "handshake; always cracked with hashcat (experimental)")
    sub.add_argument("--force", action="store_true",
                     help="attempt WPA3/SAE targets too (expected to fail; SAE "
                          "has no offline attack) instead of skipping them")
    sub.add_argument("--log", default="scope_attestation.log",
                     help="audit-trail log file")
    sub.add_argument("--dry-run", action="store_true",
                     help="select and log only; do not capture or crack")


def _add_wordlist_source_args(sub: argparse.ArgumentParser) -> None:
    """Candidate-source flags shared by the wordlist and auto subcommands
    (everything that shapes a WordlistSpec; not the output destination)."""
    sub.add_argument("--region", default="IN",
                     help="ISO region for phone numbers (default IN; US, GB, ...)")
    sub.add_argument("--start", type=int, help="first national phone number")
    sub.add_argument("--count", type=int, default=1,
                     help="consecutive phone numbers to expand (default 1)")
    sub.add_argument("--defaults", action="store_true",
                     help="include common weak and router/vendor default keys")
    sub.add_argument("--github-common", action="store_true",
                     help="include a common-password list fetched from GitHub "
                          "(SecLists, cached after first download)")
    sub.add_argument("--ssid", action="append", default=[], metavar="NAME",
                     help="add candidates from a Wi-Fi name (repeatable)")
    sub.add_argument("--bssid", action="append", default=[], metavar="MAC",
                     help="derive MAC-based default keys from a BSSID (repeatable)")
    sub.add_argument("--hex-style", action="store_true",
                     help="add uppercase-hex factory-key shapes")
    sub.add_argument("--digits", type=int, metavar="N",
                     help="all N-digit numeric router keys (8=100M; stream with -o -)")
    sub.add_argument("--digit-prefix", default="",
                     help="fix leading digits for --digits to shrink the space")
    sub.add_argument("--phone-prefix", metavar="DIGITS",
                     help="sweep ALL valid phone numbers under this prefix "
                          "(with --region); e.g. --region IN --phone-prefix 98765")
    sub.add_argument("--all-phones", action="store_true",
                     help="sweep EVERY valid number in the region (no prefix); "
                          "huge and slow -- prefer --phone-prefix")
    sub.add_argument("--phone-length", type=int, metavar="N",
                     help="national-number length for --phone-prefix "
                          "(default: inferred from the region)")
    sub.add_argument("--mangle", action="store_true",
                     help="add case/leetspeak/suffix format variants")


def build_parser() -> argparse.ArgumentParser:
    """The full argument parser, with one subparser per command."""
    parser = argparse.ArgumentParser(
        prog="wifi-audit", description=__doc__, epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    wl = sub.add_parser("wordlist", help="generate a WPA2 candidate wordlist")
    _add_wordlist_source_args(wl)
    wl.add_argument("-o", "--out", default="phone_wordlist.txt",
                    help="output file, or '-' for stdout")

    pick = sub.add_parser("pick", help="select targets from a scan and audit them")
    _add_audit_args(pick)

    live = sub.add_parser("tui", help="live ntop-style click/keyboard selector")
    _add_audit_args(live)
    live.add_argument("--refresh", type=float, default=2.0,
                      help="seconds between live CSV reloads (default 2)")

    scn = sub.add_parser("scan", help="enable monitor mode and scan (sudo)")
    scn.add_argument("--iface", default=_DEFAULT_ADAPTER,
                     help="wireless interface to put into monitor mode "
                          f"(default {_DEFAULT_ADAPTER}, the RTL8821AU adapter)")
    scn.add_argument("--seconds", type=int, default=0,
                     help="scan duration; 0 means until Ctrl-C (default 0)")
    scn.add_argument("--prefix", default="scan", help="CSV filename prefix")
    scn.add_argument("--no-kill", action="store_true",
                     help="do not stop NetworkManager/wpa_supplicant")
    scn.add_argument("--keep-monitor", action="store_true",
                     help="leave the card in monitor mode when done")

    au = sub.add_parser("auto", help="monitor, scan, select, capture and crack (sudo)")
    au.add_argument("--iface", default=_DEFAULT_ADAPTER,
                    help="wireless interface to put into monitor mode "
                         f"(default {_DEFAULT_ADAPTER}, the RTL8821AU adapter)")
    au.add_argument("--wordlist",
                    help="existing wordlist for aircrack-ng; omit to stream one "
                         "inline from the wordlist flags below (all sources by "
                         "default)")
    _add_wordlist_source_args(au)
    au.add_argument("--prefix", default="scan", help="scan CSV filename prefix")
    au.add_argument("--seconds", type=int, default=60,
                    help="capture window per selected AP (default 60)")
    au.add_argument("--deauth", type=int, default=_DEFAULT_DEAUTH,
                    help=f"deauth frames to force a handshake (injection adapter; "
                         f"default {_DEFAULT_DEAUTH}, 0 to disable)")
    au.add_argument("--hashcat", action="store_true",
                    help="crack on GPU with hashcat mode 22000 "
                         "(needs hashcat + hcxtools; falls back to aircrack-ng)")
    au.add_argument("--pmkid", action="store_true",
                    help="clientless PMKID capture (hcxdumptool) instead of a "
                         "handshake; always cracked with hashcat (experimental)")
    au.add_argument("--force", action="store_true",
                    help="attempt WPA3/SAE targets too (expected to fail; SAE "
                         "has no offline attack) instead of skipping them")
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
        defaults=args.defaults, github_common=args.github_common,
        ssids=tuple(args.ssid), bssids=tuple(args.bssid),
        hex_style=args.hex_style, digits=args.digits,
        digit_prefix=args.digit_prefix, phone_prefix=phone_prefix,
        phone_length=args.phone_length, mangle=args.mangle,
    )


def _write_wordlist(spec: WordlistSpec, sink: IO[str]) -> int:
    """Stream the spec's candidates into `sink`, returning how many were written.
    Propagates build errors (MissingDependency, RemoteWordlistError, ValueError)
    to the caller."""
    written = 0
    for candidate in build(spec):
        sink.write(candidate + "\n")
        written += 1
    return written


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
        written = _write_wordlist(spec, sink)
    except (MissingDependency, RemoteWordlistError, ValueError) as exc:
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


def _report_results(results: Sequence[tuple[scan.AP, str | None]]) -> None:
    """Log a final summary of which targets were cracked."""
    found = [(ap, key) for ap, key in results if key is not None]
    logger.info("")
    logger.info("=== Audit summary: %d target(s) ===", len(results))
    for ap, key in results:
        if key is not None:
            logger.info("  CRACKED  %s (%s)  key: %s", ap.essid, ap.bssid, key)
        else:
            logger.info("  no key   %s (%s)", ap.essid, ap.bssid)
    logger.info("%d of %d handshake(s) cracked.", len(found), len(results))


# Without an associated client there is no one to deauth, so a 4-way handshake
# can only arrive if a client happens to connect; cap that passive wait short
# instead of burning the full window (PMKID is the real clientless path).
_NO_CLIENT_SECONDS = 15


def _capture_budget(args: argparse.Namespace, client: str | None) -> tuple[int, int]:
    """How long to capture one AP and how many deauth frames to send, adapted to
    what will actually help. PMKID is clientless, so it keeps the full window and
    no deauth. With an associated client, a targeted deauth plus the full window.
    With no client, a broadcast deauth hits nobody, so drop it and shorten the
    wait (capture still early-stops the moment a handshake lands)."""
    if args.pmkid:
        return args.seconds, 0
    if client:
        return args.seconds, args.deauth
    return min(args.seconds, _NO_CLIENT_SECONDS), 0


def _run_audit(selected: Sequence[scan.AP], args: argparse.Namespace,
               source: capture.WordSource,
               clients: list[scan.Client] | None = None) -> int:
    """Attest the selection, then capture and crack every target with `source`
    (a wordlist file or a streaming factory), continuing past any that fail and
    reporting a summary at the end. `clients` lets a deauth target an associated
    station directly."""
    if not selected:
        logger.info("Nothing selected.")
        return 0
    if not attest.confirm_scope(selected, args.log):
        return 0
    if args.dry_run:
        logger.info("Dry run: selection logged, no capture performed.")
        return 0

    clients = clients or []
    results: list[tuple[scan.AP, str | None]] = []
    for ap in selected:
        if scan.is_sae_only(ap):
            if not args.force:
                logger.warning("%s (%s) is WPA3/SAE: no offline handshake or "
                               "PMKID attack applies and PMF blocks deauth -- "
                               "skipping (use --force to attempt anyway).",
                               ap.essid, ap.bssid)
                results.append((ap, None))
                continue
            logger.warning("%s (%s) is WPA3/SAE; attempting anyway (--force) -- "
                           "expected to fail.", ap.essid, ap.bssid)
        if not radio.interface_exists(args.iface):
            logger.error("interface %s is gone (USB reset or power drop?); "
                         "stopping. Replug the adapter and rerun.", args.iface)
            break
        client = scan.client_for(clients, ap.bssid)
        if not client and not args.pmkid:
            logger.info("%s has no associated client; a deauth reaches no one. "
                        "Brief passive capture only -- use --pmkid for a "
                        "clientless attack.", ap.essid)
        seconds, deauth = _capture_budget(args, client)
        try:
            key = capture.audit_target(ap, args.iface, source, seconds,
                                       deauth, client, args.hashcat, args.pmkid)
        except AircrackMissing as exc:
            # A missing suite will fail every target, so stop and report it.
            logger.error("%s", exc)
            return 1
        except (OSError, subprocess.SubprocessError) as exc:
            logger.error("auditing %s (%s) failed: %s", ap.essid, ap.bssid, exc)
            key = None
        results.append((ap, key))

    _report_results(results)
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
    clients = scan.parse_clients(args.csv)
    return _run_audit(picker.select_targets(aps), args, args.wordlist, clients)


def cmd_tui(args: argparse.Namespace) -> int:
    """Live curses target selection and audit."""
    selected = tui.select_targets(args.csv, args.refresh)
    clients = scan.parse_clients(args.csv)
    return _run_audit(selected, args, args.wordlist, clients)


def _teardown(iface: str, monitor: str, strategy: str, keep_monitor: bool) -> None:
    """Return the card to normal unless the user asked to keep monitor mode.
    `iface` is the original interface, re-managed per the release strategy."""
    if keep_monitor:
        logger.info("leaving %s in monitor mode (--keep-monitor)", monitor)
        return
    radio.stop_monitor(monitor)
    radio.restore_interface(iface, strategy)


def _warn_if_autosuspend(iface: str) -> None:
    """Warn (don't block) if the adapter is set to USB autosuspend, the usual
    cause of a mid-capture 'No such device' drop, with the one-liner to fix it."""
    if radio.usb_autosuspend_on(iface):
        logger.warning(
            "%s has USB autosuspend enabled; it may drop mid-capture. Disable it: "
            "echo on | sudo tee /sys/class/net/%s/device/power/control",
            iface, iface)


def cmd_scan(args: argparse.Namespace) -> int:
    """Enable monitor mode and run a scan, writing a CSV. Needs root."""
    _warn_if_autosuspend(args.iface)
    try:
        monitor, strategy = radio.start_monitor(
            args.iface, kill_interfering=not args.no_kill)
    except MonitorError as exc:
        logger.error("%s", exc)
        return 1
    try:
        csv = airodump.run_foreground_scan(monitor, args.prefix, args.seconds)
    except AircrackMissing as exc:
        logger.error("%s", exc)
        return 1
    finally:
        _teardown(args.iface, monitor, strategy, args.keep_monitor)
    logger.info("scan written to %s", csv)
    print(csv)
    return 0


def _with_default_sources(spec: WordlistSpec) -> WordlistSpec:
    """Every source, for when auto is given no --wordlist and no flags: all list
    words plus the full regional phone sweep. Safe as a default only because auto
    streams candidates into aircrack-ng -- the words are tried first and the
    unbounded sweep last, so it never has to be stored or finish building."""
    return replace(spec, defaults=True, github_common=True, mangle=True,
                   phone_prefix="")


def _auto_source(args: argparse.Namespace) -> capture.WordSource:
    """What auto cracks with: the file given via --wordlist, else a factory that
    streams candidates built from the wordlist flags (all sources by default).
    A factory is returned (not an iterator) so each target gets a fresh stream."""
    if args.wordlist:
        return args.wordlist
    spec = _spec_from_args(args)
    if not spec.requests_anything():
        logger.info("no wordlist flags given; defaulting to all list words "
                    "plus the full %s phone sweep", spec.region)
        spec = _with_default_sources(spec)
    return lambda: build(spec)


def cmd_auto(args: argparse.Namespace) -> int:
    """One command: choose/stream a wordlist, then monitor, background scan,
    select, capture and crack. Root."""
    source = _auto_source(args)
    if callable(source):
        # Force the eager part of the build so a missing dependency or a failed
        # GitHub fetch surfaces here, not inside the feed thread after the card
        # is already in monitor mode.
        try:
            _prime_source(source)
        except (MissingDependency, RemoteWordlistError, ValueError) as exc:
            logger.error("%s", exc)
            return 1

    iface = args.iface  # keep the original name; args.iface is reused for capture
    _warn_if_autosuspend(iface)
    try:
        monitor, strategy = radio.start_monitor(
            iface, kill_interfering=not args.no_kill)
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
        clients: list[scan.Client] = []
        with contextlib.suppress(FileNotFoundError):
            clients = scan.parse_clients(csv)
        args.iface = monitor  # capture runs on the monitor interface
        return _run_audit(selected, args, source, clients)
    except AircrackMissing as exc:
        logger.error("%s", exc)
        return 1
    finally:
        if scanner is not None:
            scanner.terminate()
        _teardown(iface, monitor, strategy, args.keep_monitor)


def _prime_source(source: capture.WordSource) -> None:
    """Pull one candidate from a streaming source so any build error is raised
    now. A fresh stream is used for the real crack, so nothing is consumed."""
    if not callable(source):
        return
    gen = source()
    try:
        next(gen, None)
    finally:
        if hasattr(gen, "close"):
            gen.close()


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
