"""Focused verification tests for Phase 4.2 freestanding 32-bit C kernel."""
from pathlib import Path
import struct
import subprocess
import tempfile

import pytest

KERNEL_DIR = Path(__file__).parent.parent / "os-dev" / "kernel"
KERNEL_ELF = KERNEL_DIR / "build" / "sentientos-kernel.elf"


def _ensure_built() -> None:
    if not KERNEL_ELF.exists():
        res = subprocess.run(["make", "-C", str(KERNEL_DIR)], capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr


def test_kernel_elf_architecture_entry_and_multiboot_header() -> None:
    _ensure_built()
    data = KERNEL_ELF.read_bytes()
    assert data[:4] == b"\x7fELF"
    assert data[4] == 1  # ELF32
    assert data[5] == 1  # little endian
    e_machine, _e_version, e_entry = struct.unpack_from("<HII", data, 18)
    assert e_machine == 3  # EM_386
    assert e_entry >= 0x00100000

    # Multiboot v1 header must be 4-byte aligned within the first 8 KiB
    magic_bytes = struct.pack("<I", 0x1BADB002)
    off = data[:8192].find(magic_bytes)
    assert off != -1 and off % 4 == 0
    magic, flags, checksum = struct.unpack_from("<III", data, off)
    assert magic == 0x1BADB002
    assert (magic + flags + checksum) & 0xFFFFFFFF == 0


def test_kernel_boots_in_qemu_and_emits_com1_banner() -> None:
    _ensure_built()
    with tempfile.NamedTemporaryFile(prefix="sentientos_p42_", suffix=".log", delete=False) as tf:
        log_path = Path(tf.name)
    try:
        subprocess.run(
            [
                "timeout",
                "2",
                "qemu-system-i386",
                "-kernel",
                str(KERNEL_ELF),
                "-serial",
                f"file:{log_path}",
                "-display",
                "none",
                "-no-reboot",
            ],
            capture_output=True,
            check=False,
        )
        serial = log_path.read_text(encoding="ascii", errors="replace")
    finally:
        log_path.unlink(missing_ok=True)

    assert "SentientOS Kernel Started" in serial
    assert "Phase 4.2 freestanding 32-bit kernel initialized." in serial
    assert "Boot protocol: Multiboot v1 verified." in serial
    assert "Serial COM1 (0x3F8): ready." in serial
    assert "Kernel entering safe halt loop." in serial
