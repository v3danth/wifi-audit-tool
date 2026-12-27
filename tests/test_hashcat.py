"""Tests for the hashcat (GPU, mode 22000) backend: tool detection, capture
conversion, output parsing and the cracking command. hashcat/hcxtools are not
run; their invocation and output are faked."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from wifi_audit import hashcat


def test_available_needs_both_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both hcxpcapngtool and hashcat must be present."""
    monkeypatch.setattr(hashcat.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert hashcat.available()
    monkeypatch.setattr(hashcat.shutil, "which",
                        lambda name: None if name == "hashcat" else "/usr/bin/x")
    assert not hashcat.available()


def test_decode_hex_passphrase() -> None:
    """hashcat's $HEX[..] form is decoded; a plain passphrase is unchanged."""
    assert hashcat._decode("$HEX[70617373]") == "pass"
    assert hashcat._decode("s3cr3tpass") == "s3cr3tpass"


def test_passphrase_reads_first_nonblank_line(tmp_path: Path) -> None:
    """--outfile-format 2 writes the plain; the first non-blank line is it."""
    out = tmp_path / "o.cracked"
    out.write_text("\n\nmykey123\nother\n", encoding="utf-8")
    assert hashcat._passphrase(out) == "mykey123"
    assert hashcat._passphrase(tmp_path / "missing") is None


def test_convert_capture_none_when_nothing_extracted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No EAPOL/PMKID means hcxpcapngtool writes nothing -> None."""
    cap = tmp_path / "c.cap"
    cap.write_bytes(b"x")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: None)  # writes no file
    assert hashcat.convert_capture(cap) is None


def test_convert_capture_returns_hashfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-empty conversion yields the .hc22000 path."""
    cap = tmp_path / "c.cap"
    cap.write_bytes(b"x")

    def fake_run(cmd: list[str], **_k: object) -> None:
        out = Path(cmd[cmd.index("-o") + 1])
        out.write_text("WPA*02*deadbeef...\n", encoding="utf-8")

    monkeypatch.setattr(subprocess, "run", fake_run)
    hash_file = hashcat.convert_capture(cap)
    assert hash_file is not None
    assert hash_file.suffix == ".hc22000"


def test_crack_file_source_builds_mode_22000_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A wordlist file is cracked with mode 22000 and the plain is read back."""
    hash_file = tmp_path / "h.hc22000"
    hash_file.write_text("WPA*02*...\n", encoding="utf-8")
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("a\nb\n", encoding="utf-8")
    seen: dict[str, list[str]] = {}

    def fake_run(cmd: list[str], **_k: object) -> None:
        seen["cmd"] = cmd
        Path(cmd[cmd.index("-o") + 1]).write_text("winnerpass\n", encoding="utf-8")

    monkeypatch.setattr(subprocess, "run", fake_run)
    key = hashcat._crack(hash_file, str(wordlist))
    assert key == "winnerpass"
    assert seen["cmd"][:4] == ["hashcat", "-m", "22000", "-a"]
    assert str(wordlist) in seen["cmd"]


def test_audit_capture_requires_toolchain(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the tools, audit_capture raises a clear HashcatMissing."""
    monkeypatch.setattr(hashcat.shutil, "which", lambda name: None)
    with pytest.raises(hashcat.HashcatMissing):
        hashcat.audit_capture(Path("x.cap"), "wl.txt")
