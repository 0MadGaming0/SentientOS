[BITS 32]
section .text

global idt_load
global isr_default
global irq0_stub
global irq1_stub

extern irq0_handler
extern irq1_handler

idt_load:
    mov eax, [esp + 4]
    lidt [eax]
    ret

isr_default:
    iretd

irq0_stub:
    pushad
    call irq0_handler
    popad
    iretd

irq1_stub:
    pushad
    call irq1_handler
    popad
    iretd
