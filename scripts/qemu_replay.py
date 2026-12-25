#!/usr/bin/env python3
"""Deterministic COM1 / ticket replay harness against os-dev/build/sentientos.img."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOOT_BIN = ROOT / "os-dev" / "stage1" / "build" / "boot.bin"
IMG = ROOT / "os-dev" / "build" / "sentientos.img"


def main() -> int:
    if BOOT_BIN.stat().st_size != 512:
        print(f"FAIL: boot.bin size={BOOT_BIN.stat().st_size}, expected 512")
        return 1

    mdir = subprocess.run(["mdir", "-i", str(IMG)], capture_output=True, text=True, check=True)
    if "STAGE2" not in mdir.stdout or "BIN" not in mdir.stdout:
        print("FAIL: STAGE2.BIN missing from FAT12 image")
        return 1

    script = (
        "(sleep 1.5; printf 'help\\nticket mem\\nticket format_disk\\napprove 1\\ndeny 2\\naudit\\n'; sleep 1) "
        f"| timeout 5s qemu-system-i386 -fda {IMG} -nographic || true"
    )
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    out = proc.stdout + proc.stderr

    required = [
        "SentientOS Stage 2 (32-bit C) loaded!",
        "sentient>",
        "Ticket #0x01 proposed (risk=MED)",
        "Ticket #0x02 proposed (risk=HIGH)",
        "Approved ticket #0x01",
        "Denied ticket #0x02",
        "#0x01 [MED] APPROVED",
        "#0x02 [HIGH] DENIED",
    ]
    missing = [s for s in required if s not in out]
    if missing:
        print(f"FAIL: missing telemetry strings: {missing}")
        print(out)
        return 1

    print("PASS: boot.bin=512B, STAGE2.BIN present, QEMU COM1 ticket/audit replay verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
