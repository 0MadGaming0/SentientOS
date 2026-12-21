
[BITS 16]
[ORG 0x7C00]

start:
    ; Set up the CPU segments
    xor ax, ax
    mov ds, ax
    mov es, ax

    ; Set up the stack
    mov ss, ax
    mov sp, 0x7C00

    ; Print the welcome message
    mov si, message

print_loop:
    lodsb
    or al, al
    jz halt

    mov ah, 0x0E
    int 0x10
    jmp print_loop

halt:
    cli
    hlt
    jmp halt

message db 'Hello, SentientOS!', 0

; Pad boot sector to 510 bytes
times 510 - ($ - $$) db 0

; Boot signature
dw 0xAA55
