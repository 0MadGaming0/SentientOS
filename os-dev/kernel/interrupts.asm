; SentientOS Phase 4.3 — GDT/IDT Loaders, CPU Exception Stubs (0-31), and IRQ Stubs (0-15)
[BITS 32]

section .text
global gdt_flush
global idt_load
global isr_stub_table
global irq_stub_table
global isr_page_fault

extern exception_handler
extern page_fault_handler
extern irq_handler

; void gdt_flush(uint32_t gdt_ptr_addr)
gdt_flush:
    mov eax, [esp + 4]
    lgdt [eax]
    mov ax, 0x10                ; GDT_KERNEL_DATA_SEL
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    jmp 0x08:.flush             ; far jump to reload CS (GDT_KERNEL_CODE_SEL)
.flush:
    ret

; void idt_load(uint32_t idt_ptr_addr)
idt_load:
    mov eax, [esp + 4]
    lidt [eax]
    ret

%macro ISR_NOERR 1
isr_stub_%1:
    push dword 0                ; dummy error code for uniform frame
    push dword %1               ; vector number
    jmp isr_common_stub
%endmacro

%macro ISR_ERR 1
isr_stub_%1:
    push dword %1               ; vector number (CPU already pushed error code)
    jmp isr_common_stub
%endmacro

%macro IRQ_STUB 2
irq_stub_%1:
    push dword 0                ; dummy error code
    push dword %2               ; remapped vector (32 + irq)
    jmp irq_common_stub
%endmacro

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

IRQ_STUB 0,  32
IRQ_STUB 1,  33
IRQ_STUB 2,  34
IRQ_STUB 3,  35
IRQ_STUB 4,  36
IRQ_STUB 5,  37
IRQ_STUB 6,  38
IRQ_STUB 7,  39
IRQ_STUB 8,  40
IRQ_STUB 9,  41
IRQ_STUB 10, 42
IRQ_STUB 11, 43
IRQ_STUB 12, 44
IRQ_STUB 13, 45
IRQ_STUB 14, 46
IRQ_STUB 15, 47

isr_common_stub:
    pusha
    push ds
    push es
    push fs
    push gs

    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    push esp                    ; pass const struct interrupt_frame *
    call exception_handler
    add esp, 4

    pop gs
    pop fs
    pop es
    pop ds
    popa
    add esp, 8                  ; pop int_no and err_code
    iret

; Dedicated #PF (vector 14) entry: CPU already pushed the real error code.
; Read CR2 immediately before any segment reload or C call.
isr_page_fault:
    push dword 14               ; vector number
    pusha
    push ds
    push es
    push fs
    push gs

    mov eax, cr2                ; capture faulting linear address immediately
    push eax                    ; arg 2: uint32_t cr2

    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    lea eax, [esp + 4]          ; arg 1: const struct interrupt_frame *
    push eax
    call page_fault_handler
    add esp, 8
.halt:
    cli
    hlt
    jmp .halt

irq_common_stub:
    pusha
    push ds
    push es
    push fs
    push gs

    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    push esp                    ; pass const struct interrupt_frame *
    call irq_handler
    add esp, 4

    pop gs
    pop fs
    pop es
    pop ds
    popa
    add esp, 8                  ; pop int_no and err_code
    iret

section .rodata
isr_stub_table:
%assign i 0
%rep 32
    dd isr_stub_%+i
%assign i i+1
%endrep

irq_stub_table:
%assign j 0
%rep 16
    dd irq_stub_%+j
%assign j j+1
%endrep
