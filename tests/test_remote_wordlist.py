"""Tests for the GitHub common-wordlist fetch and its on-disk cache."""
from __future__ import annotations

import urllib.error
from pathlib import Path

import pytest

from wifi_audit import remote_wordlist as rw


def test_cache_path_honours_xdg(monkeypatch: pytest.MonkeyPatch) -> None:
    """The cache lives under XDG_CACHE_HOME when it is set."""
    monkeypatch.setenv("XDG_CACHE_HOME", "/tmp/xdg-cache")
    assert rw._cache_path() == Path("/tmp/xdg-cache/wifi-audit/seclists-top-100000.txt")


def test_common_reads_cache_without_downloading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A populated cache is read as-is; the network is never touched, and blank
    lines are skipped."""
    cache = tmp_path / "list.txt"
    cache.write_text("password1\n\n  \ncorrecthorse\n", encoding="utf-8")
    monkeypatch.setattr(rw, "_cache_path", lambda: cache)

    def forbidden(*_args: object, **_kw: object) -> None:
        raise AssertionError("download must not run when the cache exists")

    monkeypatch.setattr(rw, "_download", forbidden)
    assert list(rw.common()) == ["password1", "  ", "correcthorse"]


def test_common_downloads_when_cache_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """When the cache is absent, common() fetches once and then yields it."""
    cache = tmp_path / "sub" / "list.txt"
    monkeypatch.setattr(rw, "_cache_path", lambda: cache)
    calls: list[str] = []

    def fake_download(url: str, dest: Path) -> None:
        calls.append(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("letmein123\n", encoding="utf-8")

    monkeypatch.setattr(rw, "_download", fake_download)
    assert list(rw.common()) == ["letmein123"]
    assert calls == [rw._COMMON_URL]


def test_common_refresh_redownloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """refresh=True re-fetches even when a cache is already present."""
    cache = tmp_path / "list.txt"
    cache.write_text("stale\n", encoding="utf-8")
    monkeypatch.setattr(rw, "_cache_path", lambda: cache)
    monkeypatch.setattr(
        rw, "_download",
        lambda url, dest: dest.write_text("fresh\n", encoding="utf-8"))
    assert list(rw.common(refresh=True)) == ["fresh"]


def test_download_failure_raises_remote_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A network error surfaces as a clear RemoteWordlistError, not a raw
    URLError the caller would have to know about."""
    def boom(*_args: object, **_kw: object) -> None:
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(rw.urllib.request, "urlopen", boom)
    with pytest.raises(rw.RemoteWordlistError, match="could not download"):
        rw._download(rw._COMMON_URL, tmp_path / "out.txt")
