[BITS 16]
[ORG 0x7E00]

stage2_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti

    ; Preserve BIOS boot drive number passed in DL
    mov [boot_drive], dl

    mov si, stage2_msg
    call print_string

    mov si, drive_msg
    call print_string

    mov al, [boot_drive]
    call print_hex_byte

    mov si, crlf
    call print_string

halt:
    cli
    hlt
    jmp halt

print_string:
    push ax
    push si
.loop:
    lodsb
    test al, al
    jz .done
    mov ah, 0x0E
    mov bh, 0x00
    int 0x10
    jmp .loop
.done:
    pop si
    pop ax
    ret

print_hex_byte:
    push ax
    push bx
    mov bl, al
    shr al, 4
    call .nibble
    mov al, bl
    and al, 0x0F
    call .nibble
    pop bx
    pop ax
    ret
.nibble:
    cmp al, 9
    jbe .digit
    add al, 'A' - 10
    jmp .emit
.digit:
    add al, '0'
.emit:
    mov ah, 0x0E
    mov bh, 0x00
    int 0x10
    ret

boot_drive db 0
stage2_msg db 13, 10, 'SentientOS Stage 2 loaded!', 13, 10, 0
drive_msg  db 'Boot drive: 0x', 0
crlf       db 13, 10, 0