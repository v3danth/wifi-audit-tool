"""Phone-number password candidates, for auditing networks whose key may be a
phone number. Pure generators; no I/O."""
from __future__ import annotations

from collections.abc import Iterator
from types import ModuleType
from typing import TYPE_CHECKING

from .wpa import is_valid_key

if TYPE_CHECKING:
    from phonenumbers import PhoneNumber

__all__ = ["formats_for", "phone_candidates", "MissingDependency"]


class MissingDependency(RuntimeError):
    """Raised when the optional phonenumbers dependency is not installed."""


def _phonenumbers() -> ModuleType:
    """Import phonenumbers lazily so the rest of the package works without it."""
    try:
        import phonenumbers

        return phonenumbers
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise MissingDependency(
            "phonenumbers is not installed; run: pip install phonenumbers "
            "(or: sudo apt install python3-phonenumbers)"
        ) from exc


def formats_for(num: PhoneNumber) -> set[str]:
    """The string forms a person might type a number as, filtered to valid
    WPA2 key lengths."""
    pn = _phonenumbers()
    fmt = pn.PhoneNumberFormat
    national = str(num.national_number)
    country = str(num.country_code)
    intl = pn.format_number(num, fmt.INTERNATIONAL)
    national_pretty = pn.format_number(num, fmt.NATIONAL)
    stripped = (
        national_pretty.replace(" ", "").replace("-", "")
        .replace("(", "").replace(")", "")
    )
    raw = {
        pn.format_number(num, fmt.E164),            # +14155550123
        pn.format_number(num, fmt.E164).lstrip("+"),
        national,                                   # 4155550123
        country + national,
        intl,
        intl.replace(" ", ""),
        national_pretty,
        stripped,
    }
    return {form for form in raw if is_valid_key(form)}


def phone_candidates(region: str, start: int, count: int) -> Iterator[str]:
    """Yield unique candidate strings for `count` consecutive numbers from
    `start`, skipping numbers that are not valid for the region."""
    pn = _phonenumbers()
    seen: set[str] = set()
    for number in range(start, start + count):
        try:
            parsed = pn.parse(str(number), region)
        except pn.NumberParseException:
            continue
        if not pn.is_valid_number(parsed):
            continue
        for form in formats_for(parsed):
            if form not in seen:
                seen.add(form)
                yield form
