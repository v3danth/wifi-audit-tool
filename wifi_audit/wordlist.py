"""Combine the candidate sources into one WPA2 wordlist stream.

Pure generators: the caller decides where the lines go (a file, or stdout piped
into aircrack-ng). The large numeric space is streamed last and never buffered.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from . import common_passwords, phone_numbers, remote_wordlist, router_formats
from .wpa import is_valid_key

__all__ = ["WordlistSpec", "build"]


@dataclass(frozen=True)
class WordlistSpec:
    """What to put in a wordlist. Every field is optional; at least one source
    must be requested or the list is empty."""

    region: str = "US"
    start: int | None = None
    count: int = 1
    defaults: bool = False
    github_common: bool = False
    ssids: tuple[str, ...] = ()
    bssids: tuple[str, ...] = ()
    hex_style: bool = False
    digits: int | None = None
    digit_prefix: str = ""
    phone_prefix: str | None = None
    phone_length: int | None = None
    mangle: bool = False

    def requests_anything(self) -> bool:
        """True if the spec asks for at least one candidate source."""
        return any((self.start is not None, self.defaults, self.github_common,
                    self.ssids, self.bssids, self.hex_style, self.digits,
                    self.phone_prefix is not None))


def _word_sources(spec: WordlistSpec) -> Iterator[str]:
    """Yield the finite, word-like candidates (everything except the numeric
    sweep), before any mangling or dedup."""
    if spec.start is not None:
        yield from phone_numbers.phone_candidates(spec.region, spec.start, spec.count)
    if spec.defaults:
        yield from common_passwords.all_common()
    if spec.github_common:
        yield from remote_wordlist.common()
    for ssid in spec.ssids:
        yield from common_passwords.with_ssid_variants(ssid)
    for bssid in spec.bssids:
        yield from router_formats.mac_based(bssid)
    if spec.hex_style:
        yield from router_formats.hex_style()


def build(spec: WordlistSpec) -> Iterator[str]:
    """Yield unique, length-valid WPA2 candidates for the spec. The numeric
    router-key sweep is streamed last so an 8-digit space never fills memory."""
    words = list(_word_sources(spec))
    if spec.mangle:
        words = common_passwords.mangle(words)

    seen: set[str] = set()
    for word in words:
        if is_valid_key(word) and word not in seen:
            seen.add(word)
            yield word

    # Streamed, not deduped against `seen`: these spaces are far too large to
    # track, and overlap with the word candidates is negligible.
    if spec.digits is not None:
        yield from router_formats.numeric_keys(spec.digits, spec.digit_prefix)
    if spec.phone_prefix is not None:
        yield from phone_numbers.phone_prefix_candidates(
            spec.region, spec.phone_prefix, spec.phone_length)
