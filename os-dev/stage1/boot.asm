[BITS 16]
[ORG 0x7C00]

start:
    ; Set up the CPU segments
    xor ax, ax
    mov ds, ax
    mov es, ax

    ; Set up the stack (grows downward from 0x7C00)
    cli
    mov ss, ax
    mov sp, 0x7C00
    sti

    ; Save BIOS boot drive number
    mov [boot_drive], dl

    ; Print the welcome message
    mov si, message

print_loop:
    lodsb
    or al, al
    jz load_stage2

    mov ah, 0x0E
    mov bh, 0x00
    int 0x10
    jmp print_loop

load_stage2:
    ; Load Stage 2 (1 sector starting at CHS 0/0/2 -> LBA 1) to 0x0000:0x7E00
    xor ax, ax
    mov es, ax
    mov bx, 0x7E00

    mov ah, 0x02          ; BIOS read sectors
    mov al, 1             ; Sector count (bump if stage2.bin > 512 bytes)
    mov ch, 0             ; Cylinder 0
    mov cl, 2             ; Sector 2 (1-indexed)
    mov dh, 0             ; Head 0
    mov dl, [boot_drive]
    mov di, 3             ; Retry count

.retry_read:
    stc                   ; Guard against BIOSes that leave CF stale on error
    int 0x13
    jnc .stage2_ready

    dec di
    jz .disk_error

    ; Reset floppy/disk controller
    push ax
    xor ah, ah
    mov dl, [boot_drive]
    int 0x13
    pop ax
    jmp .retry_read

.stage2_ready:
    mov dl, [boot_drive]
    jmp 0x0000:0x7E00

.disk_error:
    mov si, disk_err_msg
    call print_err_loop
    jmp halt

print_err_loop:
    lodsb
    or al, al
    jz .done
    mov ah, 0x0E
    mov bh, 0x00
    int 0x10
    jmp print_err_loop
.done:
    ret

halt:
    cli
    hlt
    jmp halt

boot_drive   db 0
message      db 'Hello, SentientOS!', 0
disk_err_msg db 13, 10, 'Disk read error!', 0

; Pad boot sector to 510 bytes
times 510 - ($ - $$) db 0

; Boot signature
dw 0xAA55