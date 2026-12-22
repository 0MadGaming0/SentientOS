[BITS 16]
[ORG 0x7C00]

jmp short start
nop

; --- FAT12 BIOS Parameter Block (BPB) ---
bpb_oem:                    db 'MSWIN4.1'
bpb_bytes_per_sector:       dw 512
bpb_sectors_per_cluster:    db 1
bpb_reserved_sectors:       dw 1
bpb_fat_count:              db 2
bpb_root_entries:           dw 224
bpb_total_sectors_16:       dw 2880
bpb_media_descriptor:       db 0xF0
bpb_sectors_per_fat:        dw 9
bpb_sectors_per_track:      dw 18
bpb_heads:                  dw 2
bpb_hidden_sectors:         dd 0
bpb_total_sectors_32:       dd 0

; --- Extended Boot Record (EBR) ---
ebr_drive_number:           db 0x00
ebr_reserved:               db 0x00
ebr_signature:              db 0x29
ebr_volume_id:              dd 0x53454E54      ; 'SENT'
ebr_volume_label:           db 'SENTIENTOS '
ebr_system_id:              db 'FAT12   '

start:
    ; Set up the CPU segments
    xor ax, ax
    mov ds, ax
    mov es, ax
    cld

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
    ; Load FAT12 root directory (LBA 19..32, 14 sectors) to 0x0000:0x0500
    mov ax, 19
    mov cx, 14
    mov bx, 0x0500
    call read_sectors

    ; Search root directory for 'STAGE2  BIN'
    mov cx, [bpb_root_entries]
    mov di, 0x0500
.find_loop:
    push cx
    push di
    mov cx, 11
    mov si, stage2_name
    repe cmpsb
    pop di
    pop cx
    je .found
    add di, 32
    loop .find_loop

    mov si, not_found_msg
    jmp fail

.found:
    push word [di + 26]   ; Save starting cluster

    ; Load FAT12 table (LBA 1..9, 9 sectors) to 0x0000:0x0500
    mov ax, 1
    mov cx, 9
    mov bx, 0x0500
    call read_sectors

    pop ax                ; Restore starting cluster
    mov bx, 0x7E00        ; Destination offset (ES = 0x0000)

.load_cluster:
    ; Follow FAT12 cluster chain: LBA = cluster + 31 (data starts at LBA 33, cluster 2)
    push ax
    add ax, 31
    mov cx, 1
    call read_sectors
    add bx, 512
    pop ax

    ; Compute FAT12 entry offset: cluster + (cluster / 2)
    mov si, ax
    shr si, 1
    add si, ax
    mov cx, [0x0500 + si]
    test ax, 1
    jnz .odd
    and cx, 0x0FFF
    jmp .check_eoc
.odd:
    shr cx, 4
.check_eoc:
    mov ax, cx
    cmp ax, 0x0FF8
    jb .load_cluster

    mov dl, [boot_drive]
    jmp 0x0000:0x7E00

; Read CX sectors starting at LBA AX into ES:BX (1 sector at a time)
read_sectors:
    push ax
    push cx
    push dx
    push si
    push di
.next_sector:
    push ax
    push cx
    push bx
    xor dx, dx
    div word [bpb_sectors_per_track]
    inc dx
    mov cl, dl            ; Sector (1-indexed)
    xor dx, dx
    div word [bpb_heads]
    mov dh, dl            ; Head
    mov ch, al            ; Cylinder
    mov dl, [boot_drive]
    mov di, 3             ; Retry count
.retry:
    mov ax, 0x0201        ; AH=02 read, AL=1 sector
    stc                   ; Guard against BIOSes that leave CF stale on error
    int 0x13
    jnc .ok
    dec di
    jz disk_error
    xor ah, ah            ; Reset floppy/disk controller
    mov dl, [boot_drive]
    int 0x13
    jmp .retry
.ok:
    pop bx
    add bx, 512
    pop cx
    pop ax
    inc ax
    loop .next_sector
    pop di
    pop si
    pop dx
    pop cx
    pop ax
    ret

disk_error:
    mov si, disk_err_msg
fail:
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

boot_drive    db 0
stage2_name   db 'STAGE2  BIN'
message       db 'Hello, SentientOS!', 0
disk_err_msg  db 13, 10, 'Disk read error!', 0
not_found_msg db 13, 10, 'STAGE2 missing!', 0

; Pad boot sector to 510 bytes
times 510 - ($ - $$) db 0

; Boot signature
dw 0xAA55