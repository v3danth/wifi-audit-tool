"""GPU cracking via hashcat mode 22000 (WPA-PBKDF2-PMKID+EAPOL).

A capture (.cap/.pcapng) is converted to a hashcat 22000 hash file with
hcxpcapngtool, then cracked on the GPU with hashcat -- orders of magnitude
faster than CPU aircrack-ng. This is an I/O edge: it shells out.

The exact flags target current releases (hashcat 6/7, hcxtools 6/7). They can
differ between versions; if a call fails, check `hashcat -hh` / `hcxpcapngtool
-h` on the host. Candidates are streamed into hashcat's stdin so an unbounded
sweep is never stored.
"""
from __future__ import annotations

import contextlib
import logging
import shutil
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import IO

from .capture import WordSource

__all__ = ["available", "audit_capture", "HashcatMissing"]

logger = logging.getLogger(__name__)

_MODE = "22000"


class HashcatMissing(RuntimeError):
    """Raised when hashcat or hcxpcapngtool is not installed."""


def available() -> bool:
    """True if both the converter and hashcat are installed."""
    return bool(shutil.which("hcxpcapngtool") and shutil.which("hashcat"))


def _require() -> None:
    """Raise HashcatMissing unless the GPU toolchain is present."""
    if not shutil.which("hcxpcapngtool"):
        raise HashcatMissing("hcxpcapngtool not found; install hcxtools")
    if not shutil.which("hashcat"):
        raise HashcatMissing("hashcat not found; install hashcat")


def convert_capture(cap: Path) -> Path | None:
    """Convert a capture to a hashcat 22000 hash file next to it. Returns the
    hash-file path, or None if the capture held no EAPOL/PMKID to extract."""
    hash_file = cap.with_suffix(".hc22000")
    logger.info("Converting %s -> %s (hcxpcapngtool)", cap, hash_file)
    subprocess.run(["hcxpcapngtool", "-o", str(hash_file), str(cap)], check=False)
    if hash_file.exists() and hash_file.stat().st_size > 0:
        return hash_file
    logger.info("no EAPOL/PMKID in %s; nothing for hashcat to crack", cap)
    return None


def _decode(plain: str) -> str:
    """Decode hashcat's $HEX[..] form for passphrases with odd bytes."""
    if plain.startswith("$HEX[") and plain.endswith("]"):
        try:
            return bytes.fromhex(plain[5:-1]).decode("utf-8", "replace")
        except ValueError:
            return plain
    return plain


def _passphrase(outfile: Path) -> str | None:
    """The recovered passphrase from a `--outfile-format 2` (plain only) file,
    or None if nothing was written."""
    if not outfile.exists():
        return None
    for line in outfile.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            return _decode(line.strip())
    return None


def _pump(stream: IO[str], candidates: Iterator[str]) -> None:
    """Feed candidates into hashcat's stdin, stopping when it closes the pipe."""
    try:
        for candidate in candidates:
            stream.write(candidate + "\n")
        stream.flush()
    except (BrokenPipeError, OSError):
        pass
    except Exception as exc:  # a build error mid-stream must not die silently
        logger.error("wordlist generation stopped early: %s", exc)
    finally:
        with contextlib.suppress(OSError):
            stream.close()


def _crack(hash_file: Path, source: WordSource) -> str | None:
    """Run hashcat over the hash file with a wordlist file or a streamed source.
    Returns the recovered passphrase, or None."""
    outfile = hash_file.with_suffix(".cracked")
    outfile.unlink(missing_ok=True)
    base = ["hashcat", "-m", _MODE, "-a", "0", "--quiet", "--potfile-disable",
            "-o", str(outfile), "--outfile-format", "2", str(hash_file)]
    logger.info("Running hashcat (mode %s) on %s", _MODE, hash_file)

    if callable(source):
        # Stream candidates into hashcat's stdin (no wordlist argument).
        proc = subprocess.Popen(base, stdin=subprocess.PIPE, text=True)
        assert proc.stdin is not None
        pump = threading.Thread(target=_pump, args=(proc.stdin, source()),
                                daemon=True)
        pump.start()
        proc.wait()
        pump.join(timeout=1)
    else:
        subprocess.run([*base, source], check=False)
    return _passphrase(outfile)


def audit_capture(cap: Path, source: WordSource) -> str | None:
    """Convert a capture and crack it on the GPU. Returns the passphrase, or None
    if there was nothing to crack or it was not found. Raises HashcatMissing if
    the toolchain is absent."""
    _require()
    hash_file = convert_capture(cap)
    if hash_file is None:
        return None
    return _crack(hash_file, source)
