"""Focused QEMU verification tests for Phase 4.3 (GDT, IDT, Exceptions, PIC, PIT)."""
from pathlib import Path
import subprocess
import tempfile

KERNEL_DIR = Path(__file__).parent.parent / "os-dev" / "kernel"
KERNEL_ELF = KERNEL_DIR / "build" / "sentientos-kernel.elf"
KERNEL_EXC_ELF = KERNEL_DIR / "build" / "sentientos-kernel-test-exc.elf"


def _build(target: str = "all") -> None:
    res = subprocess.run(["make", "-C", str(KERNEL_DIR), target], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def _boot_serial(elf_path: Path, seconds: int = 2) -> str:
    with tempfile.NamedTemporaryFile(prefix="sentientos_p43_", suffix=".log", delete=False) as tf:
        log_path = Path(tf.name)
    try:
        subprocess.run(
            [
                "timeout",
                str(seconds),
                "qemu-system-i386",
                "-kernel",
                str(elf_path),
                "-serial",
                f"file:{log_path}",
                "-display",
                "none",
                "-no-reboot",
            ],
            capture_output=True,
            check=False,
        )
        return log_path.read_text(encoding="ascii", errors="replace")
    finally:
        log_path.unlink(missing_ok=True)


def test_gdt_idt_pic_and_pit_ticks_in_qemu() -> None:
    _build("all")
    serial = _boot_serial(KERNEL_ELF, seconds=2)
    # P4.2 regressions
    assert "SentientOS Kernel Started" in serial
    assert "Boot protocol: Multiboot v1 verified." in serial
    assert "Serial COM1 (0x3F8): ready." in serial
    # P4.3 initialization
    assert "GDT: initialized (null, kcode=0x08, kdata=0x10)." in serial
    assert "IDT: initialized (exceptions 0-31, IRQs 32-47)." in serial
    assert "PIC: remapped (master=32-39, slave=40-47, all masked)." in serial
    assert "PIT: configured at 100 Hz (IRQ0 unmasked)." in serial
    assert "Kernel entering safe halt loop." in serial
    # Timer IRQ0 delivery and progression (100 Hz -> 25 ticks in ~0.25s)
    assert "PIT tick=1" in serial
    assert "PIT tick=25" in serial


def test_controlled_divide_by_zero_exception_dispatch_and_halt() -> None:
    _build("test-exc")
    serial = _boot_serial(KERNEL_EXC_ELF, seconds=1)
    assert "[TEST] Triggering controlled divide-by-zero exception." in serial
    assert "[EXCEPTION] vector=0 name=Divide Error (#DE) err=0x00000000 eip=0x" in serial
    assert "[HALT] Fatal CPU exception. System halted safely." in serial
    # Must NOT continue into normal halt loop / enable timer ticks after fatal exception
    assert "PIT tick=" not in serial
