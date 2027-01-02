#ifndef SENTIENTOS_IDT_H
#define SENTIENTOS_IDT_H

#include <stdint.h>

#define IDT_ENTRIES        256U
#define IDT_FLAG_INT_GATE  0x8EU  /* Present, Ring 0, 32-bit interrupt gate */

struct interrupt_frame {
    uint32_t gs;
    uint32_t fs;
    uint32_t es;
    uint32_t ds;
    uint32_t edi;
    uint32_t esi;
    uint32_t ebp;
    uint32_t esp_dummy;
    uint32_t ebx;
    uint32_t edx;
    uint32_t ecx;
    uint32_t eax;
    uint32_t int_no;
    uint32_t err_code;
    uint32_t eip;
    uint32_t cs;
    uint32_t eflags;
} __attribute__((packed));

void idt_init(void);
void idt_set_gate(uint8_t vector, uint32_t handler, uint16_t selector, uint8_t flags);

void exception_handler(const struct interrupt_frame *frame);
void page_fault_handler(const struct interrupt_frame *frame, uint32_t cr2);
void irq_handler(const struct interrupt_frame *frame);

#endif /* SENTIENTOS_IDT_H */
