#!/usr/bin/env python3
"""Generate phone-number password candidates for auditing YOUR OWN Wi-Fi.

Many people set a Wi-Fi password to a phone number in some format. This builds a
wordlist of plausible formats for a given number or range, to run with aircrack-ng
against a handshake you captured from a network you own or are authorized to test.

It does NOT scan, capture, or attack anything. It only writes a text file.

Requires: pip install phonenumbers
"""
from __future__ import annotations

import argparse
import sys


def _require_phonenumbers():
    """Import phonenumbers lazily so the rest of the CLI works without it."""
    try:
        import phonenumbers
        from phonenumbers import PhoneNumberFormat
        return phonenumbers, PhoneNumberFormat
    except ImportError:
        sys.exit("Install the dependency first:  "
                 "sudo apt install python3-phonenumbers  (or: pip install phonenumbers)")


def formats_for(num, phonenumbers, PhoneNumberFormat) -> set[str]:
    """Return the common string forms a person might type as a password."""
    e164 = phonenumbers.format_number(num, PhoneNumberFormat.E164)        # +14155550123
    intl = phonenumbers.format_number(num, PhoneNumberFormat.INTERNATIONAL)
    natl = phonenumbers.format_number(num, PhoneNumberFormat.NATIONAL)
    national_number = str(num.national_number)                           # 4155550123
    cc = str(num.country_code)

    raw = {
        e164,                       # +14155550123
        e164.lstrip("+"),           # 14155550123
        national_number,            # 4155550123
        cc + national_number,       # 14155550123 (explicit)
        intl.replace(" ", ""),
        intl,
        natl,
        natl.replace(" ", "").replace("-", "").replace("(", "").replace(")", ""),
    }
    # WPA2 requires 8-63 chars; drop anything too short to be a valid key.
    return {w for w in raw if 8 <= len(w) <= 63}


def candidates(region: str, start: int, count: int):
    """Yield formatted candidates for `count` numbers starting at `start`."""
    phonenumbers, PhoneNumberFormat = _require_phonenumbers()
    seen: set[str] = set()
    for n in range(start, start + count):
        try:
            num = phonenumbers.parse(str(n), region)
        except phonenumbers.NumberParseException:
            continue
        if not phonenumbers.is_valid_number(num):
            continue
        for form in formats_for(num, phonenumbers, PhoneNumberFormat):
            if form not in seen:
                seen.add(form)
                yield form


def main() -> None:
    from . import common_passwords as cp

    p = argparse.ArgumentParser(description=__doc__)
    # Phone-number candidates (optional).
    p.add_argument("--region", default="US",
                   help="ISO region for phone numbers, e.g. US, IN, GB, DE")
    p.add_argument("--start", type=int,
                   help="First national number, e.g. 9876543210 (IN) / 4155550100 (US)")
    p.add_argument("--count", type=int, default=1,
                   help="How many consecutive numbers to expand (default 1)")
    # Common / default / vendor passwords.
    p.add_argument("--defaults", action="store_true",
                   help="include common weak + router/vendor default passwords")
    # Wi-Fi name (SSID) as password.
    p.add_argument("--ssid", action="append", default=[],
                   help="add candidates built from a Wi-Fi name (repeatable)")
    # Formats / mangling.
    p.add_argument("--mangle", action="store_true",
                   help="expand with case/leetspeak/suffix format variants")
    p.add_argument("-o", "--out", default="phone_wordlist.txt",
                   help="Output file (default phone_wordlist.txt)")
    args = p.parse_args()

    if not (args.start or args.defaults or args.ssid):
        p.error("nothing to generate: pass --start, --defaults, and/or --ssid")

    pool: list[str] = []
    if args.start:
        pool.extend(candidates(args.region, args.start, args.count))
    if args.defaults:
        pool.extend(cp.all_common())
    for name in args.ssid:
        pool.extend(cp.with_ssid_variants(name))

    if args.mangle:
        pool = cp.mangle(pool)

    # Final dedup, preserving order and WPA2 length validity.
    seen: set[str] = set()
    written = 0
    with open(args.out, "w") as fh:
        for cand in pool:
            if cand in seen or not (8 <= len(cand) <= 63):
                continue
            seen.add(cand)
            fh.write(cand + "\n")
            written += 1

    print(f"Wrote {written} unique candidates to {args.out}")
    print("Use against an AUTHORIZED, in-scope capture only:")
    print(f"  aircrack-ng -w {args.out} your-capture-01.cap")


if __name__ == "__main__":
    main()
