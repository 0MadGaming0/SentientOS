; SentientOS Phase 4.2 — Multiboot v1 32-bit Kernel Entry Point
[BITS 32]

MBOOT_MAGIC     equ 0x1BADB002
MBOOT_FLAGS     equ 0x00000003      ; page-align modules + provide memory info
MBOOT_CHECKSUM  equ -(MBOOT_MAGIC + MBOOT_FLAGS)

section .multiboot
align 4
    dd MBOOT_MAGIC
    dd MBOOT_FLAGS
    dd MBOOT_CHECKSUM

section .bss
align 16
global stack_bottom
global stack_top
stack_bottom:
    resb 16384                      ; 16 KiB kernel stack
stack_top:

section .text
global _start
extern kmain

_start:
    cli                             ; keep interrupts disabled during early init
    mov esp, stack_top              ; establish 16-byte aligned stack
    and esp, 0xFFFFFFF0

    ; cdecl arguments for kmain(uint32_t multiboot_magic, uint32_t multiboot_info)
    push ebx                        ; arg 2: multiboot info pointer
    push eax                        ; arg 1: multiboot magic
    call kmain
    add esp, 8

.hang:
    cli
    hlt
    jmp .hang
