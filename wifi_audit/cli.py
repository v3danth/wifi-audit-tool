#!/usr/bin/env python3
"""Unified CLI entry point for wifi-audit-tool.

Subcommands:
  wordlist   Build a phone-number password candidate list (your own audit).
  pick       List scanned APs, select in-scope target(s), capture + crack.

For AUTHORIZED engagements only: networks you own or are explicitly, contractually
permitted in writing to test. Being physically on-site, or near a network, is not
authorization. You -- the operator -- are responsible for staying within scope.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import phone_wordlist
from . import picker


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="wifi-audit", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("wordlist", add_help=False,
                   help="generate a phone-number wordlist (see 'wordlist -h')")
    sub.add_parser("pick", add_help=False,
                   help="select in-scope targets and audit them (see 'pick -h')")

    # Split argv at the subcommand so each module parses its own flags.
    argv = argv if argv is not None else sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "--version"):
        p.parse_args(argv)
        return

    cmd, rest = argv[0], argv[1:]
    sys.argv = [f"wifi-audit {cmd}", *rest]
    try:
        if cmd == "wordlist":
            phone_wordlist.main()
        elif cmd == "pick":
            picker.main()
        else:
            p.parse_args(argv)  # unknown -> argparse error
    except BrokenPipeError:
        # Downstream (head, aircrack-ng) closed the pipe early; exit quietly.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
