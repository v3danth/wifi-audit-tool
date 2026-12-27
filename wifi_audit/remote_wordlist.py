"""Fetch a common-password wordlist from GitHub (SecLists) and cache it.

This is a network edge: the list is downloaded once, cached under the user's
cache dir, and thereafter read from disk. Lines are yielded as-is; the caller's
WPA length/validity filter decides what survives.
"""
from __future__ import annotations

import logging
import os
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

__all__ = ["RemoteWordlistError", "common"]

logger = logging.getLogger(__name__)


class RemoteWordlistError(RuntimeError):
    """Raised when the common wordlist cannot be fetched or read."""


# SecLists' top common credentials: widely used, with plenty of >=8-char
# WPA-valid entries. Served from master; cached locally after the first fetch.
_COMMON_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    "master/Passwords/Common-Credentials/"
    "xato-net-10-million-passwords-100000.txt"
)
_TIMEOUT_SECONDS = 30
# Generic client name only: never leak the operator or machine to GitHub.
_USER_AGENT = "wifi-audit/wordlist-fetch"


def _cache_path() -> Path:
    """Where the downloaded list is cached (XDG cache dir, else ~/.cache)."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "wifi-audit" / "seclists-top-100000.txt"


def _download(url: str, dest: Path) -> None:
    """Fetch `url` into `dest`, creating parent dirs. Raises on any failure."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as resp:
            data = resp.read()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RemoteWordlistError(
            f"could not download the common wordlist from GitHub: {exc}. "
            "Check your connection, or pass a local --wordlist instead."
        ) from exc
    dest.write_bytes(data)


def common(refresh: bool = False) -> Iterator[str]:
    """Yield common passwords from the cached SecLists list, downloading it on
    first use. `refresh` forces a re-download. Raises RemoteWordlistError if the
    list cannot be obtained."""
    cache = _cache_path()
    if refresh or not cache.exists() or cache.stat().st_size == 0:
        logger.info("fetching common wordlist from GitHub (cached at %s)", cache)
        _download(_COMMON_URL, cache)
    with cache.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            word = line.rstrip("\n")
            if word:
                yield word
