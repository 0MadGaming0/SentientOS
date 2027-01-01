/* SentientOS Phase 4.2 — Freestanding 32-bit Linker Script */
ENTRY(_start)

SECTIONS
{
    /* Load kernel at 1 MiB (standard Multiboot load address). */
    . = 0x00100000;

    .text ALIGN(4K) :
    {
        *(.multiboot)   /* Must stay within first 8 KiB of the kernel image. */
        *(.text*)
    }

    .rodata ALIGN(4K) :
    {
        *(.rodata*)
    }

    .data ALIGN(4K) :
    {
        *(.data*)
    }

    .bss ALIGN(4K) :
    {
        *(COMMON)
        *(.bss*)
    }
}
