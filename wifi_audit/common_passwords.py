"""Common/default WPA2 password candidates for hardening audits.

These are well-known weak passwords and typical router/ISP defaults. WPA2 keys
must be 8-63 characters, so entries shorter than 8 are dropped automatically by
the generator -- they are kept here only because people pad them (e.g. "admin" ->
"admin123"). The point of testing these is defensive: any network whose key is on
this list must be changed to a long random passphrase or WPA3-SAE.
"""
from __future__ import annotations

from collections.abc import Iterable

from .wpa import is_valid_key

__all__ = ["all_common", "with_ssid_variants", "mangle"]

# Most common human-chosen weak passwords (8+ chars where WPA2-valid).
COMMON = [
    "password", "Password", "password1", "password123", "Password1",
    "12345678", "123456789", "1234567890", "123456789", "0123456789",
    "qwertyuiop", "qwerty123", "1qaz2wsx", "1q2w3e4r", "1q2w3e4r5t",
    "iloveyou", "admin123", "administrator", "letmein1", "welcome1",
    "welcome123", "changeme", "changeme123", "trustno1", "sunshine",
    "princess", "football", "baseball", "superman", "whatever",
    "passw0rd", "p@ssw0rd", "P@ssw0rd", "secret123", "monkey123",
    "abc12345", "a1b2c3d4", "aa123456", "zxcvbnm1", "qazwsxedc",
]

# Typical Wi-Fi / router / ISP default-style passwords.
DEFAULTS = [
    "admin123", "adminadmin", "administrator", "router123", "wireless",
    "wifi12345", "internet", "changeme", "default123", "guestguest",
    "password1", "network123", "cisco123", "linksys123", "netgear1",
    "dlink1234", "tplink123", "comcast123", "xfinitywifi", "attwifi123",
    "verizon123", "myhomewifi", "homewifi1", "mywifipass", "freewifi1",
]

# Known vendor/router default-style Wi-Fi keys (older or weak-default models).
# NOTE: most modern routers ship a UNIQUE random key printed on a label, so these
# only catch kit left on an old universal default or reset to a weak factory key.
# Testing them proves whether factory defaults were ever changed.
VENDOR_DEFAULTS = [
    # generic factory strings
    "admin1234", "password1", "wireless1", "default1234",
    # TP-Link
    "tplink123", "tplinkwifi", "admintplink",
    # Netgear
    "netgear123", "password1", "sharp-noodle-123", "basic-cloud-85",
    # D-Link
    "dlink1234", "admindlink", "password1",
    # Linksys
    "linksys123", "adminlinksys", "password1",
    # Asus
    "asusadmin1", "admin12345",
    # Belkin
    "belkin1234", "password1",
    # Huawei / ISP
    "huawei123", "admin@huawei", "changeme123",
    # Xfinity / Comcast / AT&T / common ISP defaults
    "xfinitywifi", "comcast123", "attwifi123", "verizon123", "optimum123",
    # Tenda / Mercusys / budget brands
    "tenda1234", "mercusys12", "zyxel1234",
]

# Keyboard walks and date-style patterns people reuse.
PATTERNS = [
    "qwertzuiop", "asdfghjkl1", "zaq12wsx", "0okm9ijn", "poiuytrewq",
    "01011990", "01012000", "12121212", "11111111", "00000000",
    "12344321", "87654321", "19901990", "20002000", "10203040",
]


def all_common() -> list[str]:
    """Deduped common, default and vendor candidates valid as WPA2 keys, in a
    stable order."""
    words = (*COMMON, *DEFAULTS, *VENDOR_DEFAULTS, *PATTERNS)
    return [w for w in dict.fromkeys(words) if is_valid_key(w)]


# Common character substitutions people make ("leetspeak").
_LEET = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"}
# Suffixes people append to satisfy "needs a number/symbol" rules.
_SUFFIXES = ("", "1", "12", "123", "1234", "!", "@", "2023", "2024", "2025")


def _leet(word: str) -> str:
    """A leetspeak spelling of a word (a->@, e->3, ...)."""
    return "".join(_LEET.get(char, char) for char in word)


def mangle(words: Iterable[str]) -> list[str]:
    """Expand each word into the formats people actually use: case variants, a
    leetspeak form, and each with common numeric/symbol suffixes. Deduped and
    length-valid, order preserved."""
    out: list[str] = []
    seen: set[str] = set()
    for word in words:
        bases = dict.fromkeys(
            (word, word.lower(), word.upper(), word.capitalize(), _leet(word.lower()))
        )
        for base in bases:
            for suffix in _SUFFIXES:
                candidate = base + suffix
                if is_valid_key(candidate) and candidate not in seen:
                    seen.add(candidate)
                    out.append(candidate)
    return out


_SSID_SUFFIXES = ("", "1", "123", "1234", "12345", "123456", "!", "@123",
                  "2021", "2022", "2023", "2024", "2025", "wifi", "WiFi")


def with_ssid_variants(ssid: str) -> list[str]:
    """Candidates built from a Wi-Fi name, since people reuse the network name
    as the key, e.g. 'ClientCorp' -> ClientCorp123, ClientCorp2024, ClientCorp!."""
    base = ssid.strip()
    if not base:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for variant in dict.fromkeys((base, base.lower(), base.upper(), base.capitalize())):
        for suffix in _SSID_SUFFIXES:
            candidate = variant + suffix
            if is_valid_key(candidate) and candidate not in seen:
                seen.add(candidate)
                out.append(candidate)
    return out
