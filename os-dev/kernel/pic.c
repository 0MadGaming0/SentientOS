#include "pic.h"

#define PIC1_CMD  0x20U
#define PIC1_DATA 0x21U
#define PIC2_CMD  0xA0U
#define PIC2_DATA 0xA1U
#define PIC_EOI   0x20U

static inline void outb(uint16_t port, uint8_t value)
{
    __asm__ volatile ("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void io_wait(void)
{
    outb(0x80U, 0x00U);
}

void pic_init(void)
{
    /* Start initialization sequence (ICW1: cascade, ICW4 needed). */
    outb(PIC1_CMD, 0x11U);
    io_wait();
    outb(PIC2_CMD, 0x11U);
    io_wait();

    /* ICW2: vector offsets. */
    outb(PIC1_DATA, PIC_MASTER_OFFSET);
    io_wait();
    outb(PIC2_DATA, PIC_SLAVE_OFFSET);
    io_wait();

    /* ICW3: wiring (slave on IRQ2). */
    outb(PIC1_DATA, 0x04U);
    io_wait();
    outb(PIC2_DATA, 0x02U);
    io_wait();

    /* ICW4: 8086/88 mode. */
    outb(PIC1_DATA, 0x01U);
    io_wait();
    outb(PIC2_DATA, 0x01U);
    io_wait();

    /* Mask all IRQs initially; unmask explicitly per driver. */
    outb(PIC1_DATA, 0xFFU);
    outb(PIC2_DATA, 0xFFU);
}

void pic_mask_irq(uint8_t irq)
{
    uint16_t port;
    uint8_t value;
    if (irq >= 16U) {
        return;
    }
    if (irq < 8U) {
        port = PIC1_DATA;
    } else {
        port = PIC2_DATA;
        irq = (uint8_t)(irq - 8U);
    }
    value = (uint8_t)(inb(port) | (1U << irq));
    outb(port, value);
}

void pic_unmask_irq(uint8_t irq)
{
    uint16_t port;
    uint8_t value;
    if (irq >= 16U) {
        return;
    }
    if (irq < 8U) {
        port = PIC1_DATA;
    } else {
        port = PIC2_DATA;
        irq = (uint8_t)(irq - 8U);
        /* Ensure cascade line (IRQ2) on master PIC is unmasked. */
        outb(PIC1_DATA, (uint8_t)(inb(PIC1_DATA) & ~(1U << 2)));
    }
    value = (uint8_t)(inb(port) & ~(1U << irq));
    outb(port, value);
}

void pic_send_eoi(uint8_t irq)
{
    if (irq >= 8U) {
        outb(PIC2_CMD, PIC_EOI);
    }
    outb(PIC1_CMD, PIC_EOI);
}
