[BITS 16]
[EXTERN kmain]
GLOBAL _start
_start:
    cli
    mov [boot_drive], dl
    lgdt [gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp 0x08:.pm32
[BITS 32]
.pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x90000
    xor eax, eax
    mov al, [boot_drive]
    push eax
    call kmain
.halt:
    cli
    hlt
    jmp .halt
boot_drive: db 0
gdt_start:
    dq 0
    dw 0xFFFF, 0x0000, 0x9A00, 0x00CF
    dw 0xFFFF, 0x0000, 0x9200, 0x00CF
gdt_end:
gdt_desc:
    dw gdt_end - gdt_start - 1
    dd gdt_start