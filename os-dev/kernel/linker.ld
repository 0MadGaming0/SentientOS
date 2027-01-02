/* SentientOS Phase 4.2 — Freestanding 32-bit Linker Script */
ENTRY(_start)

SECTIONS
{
    /* Load kernel at 1 MiB (standard Multiboot load address). */
    . = 0x00100000;
    _kernel_start = .;

    .text ALIGN(4K) :
    {
        _text_start = .;
        *(.multiboot)   /* Must stay within first 8 KiB of the kernel image. */
        *(.text*)
        . = ALIGN(4K);
        _text_end = .;
    }

    .rodata ALIGN(4K) :
    {
        _rodata_start = .;
        *(.rodata*)
        . = ALIGN(4K);
        _rodata_end = .;
    }

    .data ALIGN(4K) :
    {
        _data_start = .;
        *(.data*)
        . = ALIGN(4K);
        _data_end = .;
    }

    .bss ALIGN(4K) :
    {
        _bss_start = .;
        *(COMMON)
        *(.bss*)
        . = ALIGN(4K);
        _bss_end = .;
    }

    _kernel_end = .;
}
