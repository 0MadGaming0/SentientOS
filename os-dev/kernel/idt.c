#include "idt.h"
#include "gdt.h"
#include "pic.h"
#include "pit.h"
#include "serial.h"
#include "vga.h"

struct idt_entry {
    uint16_t base_low;
    uint16_t selector;
    uint8_t  zero;
    uint8_t  flags;
    uint16_t base_high;
} __attribute__((packed));

struct idt_ptr {
    uint16_t limit;
    uint32_t base;
} __attribute__((packed));

extern void idt_load(uint32_t idt_ptr_addr);
extern uint32_t isr_stub_table[32];
extern uint32_t irq_stub_table[16];
extern void isr_page_fault(void);

static struct idt_entry g_idt[IDT_ENTRIES];
static struct idt_ptr   g_idt_ptr;

static const char *const g_exception_names[32] = {
    "Divide Error (#DE)",
    "Debug (#DB)",
    "Non-Maskable Interrupt",
    "Breakpoint (#BP)",
    "Overflow (#OF)",
    "BOUND Range Exceeded (#BR)",
    "Invalid Opcode (#UD)",
    "Device Not Available (#NM)",
    "Double Fault (#DF)",
    "Coprocessor Segment Overrun",
    "Invalid TSS (#TS)",
    "Segment Not Present (#NP)",
    "Stack-Segment Fault (#SS)",
    "General Protection Fault (#GP)",
    "Page Fault (#PF)",
    "Reserved",
    "x87 Floating-Point (#MF)",
    "Alignment Check (#AC)",
    "Machine Check (#MC)",
    "SIMD Floating-Point (#XM)",
    "Virtualization (#VE)",
    "Control Protection (#CP)",
    "Reserved", "Reserved", "Reserved", "Reserved",
    "Reserved", "Reserved",
    "Hypervisor Injection (#HV)",
    "VMM Communication (#VC)",
    "Security Exception (#SX)",
    "Reserved"
};

static void log_both(const char *msg)
{
    vga_write(msg);
    serial_write(msg);
}

static void log_hex32(uint32_t val)
{
    static const char hex[] = "0123456789ABCDEF";
    char buf[11];
    int i;
    buf[0] = '0';
    buf[1] = 'x';
    for (i = 0; i < 8; i++) {
        buf[2 + i] = hex[(val >> ((7 - i) * 4)) & 0x0FU];
    }
    buf[10] = '\0';
    log_both(buf);
}

static void log_u32(uint32_t val)
{
    char buf[11];
    int i = 0;
    int j;
    if (val == 0U) {
        log_both("0");
        return;
    }
    while (val > 0U && i < 10) {
        buf[i++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    for (j = i - 1; j >= 0; j--) {
        char ch[2] = { buf[j], '\0' };
        log_both(ch);
    }
}

void idt_set_gate(uint8_t vector, uint32_t handler, uint16_t selector, uint8_t flags)
{
    g_idt[vector].base_low  = (uint16_t)(handler & 0xFFFFU);
    g_idt[vector].selector  = selector;
    g_idt[vector].zero      = 0U;
    g_idt[vector].flags     = flags;
    g_idt[vector].base_high = (uint16_t)((handler >> 16) & 0xFFFFU);
}

void idt_init(void)
{
    uint32_t i;

    g_idt_ptr.limit = (uint16_t)(sizeof(g_idt) - 1U);
    g_idt_ptr.base  = (uint32_t)&g_idt;

    for (i = 0; i < IDT_ENTRIES; i++) {
        idt_set_gate((uint8_t)i, 0U, 0U, 0U);
    }

    for (i = 0; i < 32U; i++) {
        idt_set_gate((uint8_t)i, isr_stub_table[i], GDT_KERNEL_CODE_SEL, IDT_FLAG_INT_GATE);
    }
    /* Dedicated #PF (vector 14) handler capturing CR2 immediately on entry. */
    idt_set_gate(14U, (uint32_t)isr_page_fault, GDT_KERNEL_CODE_SEL, IDT_FLAG_INT_GATE);
    for (i = 0; i < 16U; i++) {
        idt_set_gate((uint8_t)(PIC_MASTER_OFFSET + i), irq_stub_table[i], GDT_KERNEL_CODE_SEL, IDT_FLAG_INT_GATE);
    }

    idt_load((uint32_t)&g_idt_ptr);
}

void exception_handler(const struct interrupt_frame *frame)
{
    const char *name = (frame != 0 && frame->int_no < 32U)
        ? g_exception_names[frame->int_no]
        : "Unknown Exception";

    vga_set_color(VGA_COLOR_AMBER);
    log_both("\n[EXCEPTION] vector=");
    log_u32(frame != 0 ? frame->int_no : 0xFFFFFFFFU);
    log_both(" name=");
    log_both(name);
    log_both(" err=");
    log_hex32(frame != 0 ? frame->err_code : 0U);
    log_both(" eip=");
    log_hex32(frame != 0 ? frame->eip : 0U);
    log_both("\n[HALT] Fatal CPU exception. System halted safely.\n");

    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

void page_fault_handler(const struct interrupt_frame *frame, uint32_t cr2)
{
    uint32_t err = (frame != 0) ? frame->err_code : 0U;
    uint32_t eip = (frame != 0) ? frame->eip : 0U;
    uint32_t cs  = (frame != 0) ? frame->cs : 0U;

    vga_set_color(VGA_COLOR_AMBER);
    log_both("\n[PAGE FAULT] vector=14 (#PF)\n");
    log_both("  cr2=");
    log_hex32(cr2);
    log_both(" err=");
    log_hex32(err);
    log_both("\n  eip=");
    log_hex32(eip);
    log_both(" cs=");
    log_hex32(cs);
    log_both("\n  cause=");
    log_both((err & (1U << 0)) ? "protection-violation" : "non-present");
    log_both(" access=");
    log_both((err & (1U << 1)) ? "write" : "read");
    log_both(" privilege=");
    log_both((err & (1U << 2)) ? "user" : "supervisor");
    log_both("\n  rsvd=");
    log_both((err & (1U << 3)) ? "yes" : "no");
    log_both(" fetch=");
    log_both((err & (1U << 4)) ? "yes" : "no");
    log_both(" pk=");
    log_both((err & (1U << 5)) ? "set(unsupported)" : "clear(n/a)");
    log_both(" ss=");
    log_both((err & (1U << 6)) ? "set(unsupported)" : "clear(n/a)");
    if ((err & 0xFFFFFF80U) != 0U) {
        log_both(" upper_rsvd=");
        log_hex32(err & 0xFFFFFF80U);
    }
    log_both("\n[HALT] Fatal page fault. System halted safely.\n");

    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

void irq_handler(const struct interrupt_frame *frame)
{
    uint8_t irq;
    if (frame == 0 || frame->int_no < PIC_MASTER_OFFSET || frame->int_no >= PIC_MASTER_OFFSET + 16U) {
        return;
    }

    irq = (uint8_t)(frame->int_no - PIC_MASTER_OFFSET);
    if (irq == 0U) {
        pit_on_tick();
    }

    /* Acknowledge PIC only after the handler has completed. */
    pic_send_eoi(irq);
}
