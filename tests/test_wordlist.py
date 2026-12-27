"""Tests for wordlist assembly: source selection, the GitHub source, length
filtering and dedup."""
from __future__ import annotations

import pytest

from wifi_audit import wordlist
from wifi_audit.wordlist import WordlistSpec, build


def test_requests_anything_counts_github_common() -> None:
    """A spec that asks only for the GitHub list still requests a source."""
    assert WordlistSpec(github_common=True).requests_anything()
    assert not WordlistSpec().requests_anything()


def test_build_includes_github_common(monkeypatch: pytest.MonkeyPatch) -> None:
    """github_common pulls candidates from remote_wordlist.common into the list,
    keeping only WPA-valid lengths and dropping duplicates."""
    monkeypatch.setattr(
        wordlist.remote_wordlist, "common",
        lambda: iter(["short", "goodpass1", "goodpass1", "anotherkey"]))
    out = list(build(WordlistSpec(github_common=True)))
    assert "goodpass1" in out
    assert "anotherkey" in out
    assert "short" not in out            # under 8 chars -> filtered
    assert out.count("goodpass1") == 1    # deduped


def test_build_empty_without_sources() -> None:
    """With no source requested, the stream is empty."""
    assert list(build(WordlistSpec())) == []
