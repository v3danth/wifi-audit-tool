"""Tests for the clientless PMKID path: tool detection and the per-AP BPF
filter. hcxdumptool/hashcat are not run."""
from __future__ import annotations

import pytest

from wifi_audit import pmkid


def test_bpf_filter_targets_one_ap() -> None:
    """The filter pins capture to the AP's MAC (lower-case, no separators) across
    the three address fields, which is what hcxdumptool --bpfc expects."""
    expr = pmkid._bpf_filter("AA:BB:CC:DD:EE:FF")
    assert "aabbccddeeff" in expr
    assert ":" not in expr
    assert "wlan addr1 aabbccddeeff" in expr
    assert "wlan addr2 aabbccddeeff" in expr
    assert "wlan addr3 aabbccddeeff" in expr


def test_available_needs_hcxdumptool_and_hashcat(
    monkeypatch: pytest.MonkeyPatch) -> None:
    """PMKID needs hcxdumptool to capture and the hashcat toolchain to crack."""
    monkeypatch.setattr(pmkid.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(pmkid.hashcat, "available", lambda: True)
    assert pmkid.available()
    monkeypatch.setattr(pmkid.hashcat, "available", lambda: False)
    assert not pmkid.available()
    monkeypatch.setattr(pmkid.hashcat, "available", lambda: True)
    monkeypatch.setattr(pmkid.shutil, "which", lambda name: None)
    assert not pmkid.available()


def test_require_raises_without_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """A clear error names what is missing before anything is attempted."""
    monkeypatch.setattr(pmkid.shutil, "which", lambda name: None)
    with pytest.raises(pmkid.PmkidMissing):
        pmkid._require()
