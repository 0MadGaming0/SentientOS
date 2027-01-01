#include <stdint.h>

#include "gdt.h"
#include "idt.h"
#include "pic.h"
#include "pit.h"
#include "serial.h"
#include "vga.h"

#define MULTIBOOT_BOOTLOADER_MAGIC 0x2BADB002U

static void klog(const char *msg)
{
    vga_write(msg);
    serial_write(msg);
}

void kmain(uint32_t multiboot_magic, uint32_t multiboot_info_addr)
{
    (void)multiboot_info_addr;

    vga_init();
    vga_set_color(VGA_COLOR_AMBER);
    (void)serial_init();

    klog("SentientOS Kernel Started\n");
    vga_set_color(VGA_COLOR_LIGHT_GREY);
    klog("Phase 4.2 freestanding 32-bit kernel initialized.\n");

    if (multiboot_magic == MULTIBOOT_BOOTLOADER_MAGIC) {
        klog("Boot protocol: Multiboot v1 verified.\n");
    } else {
        klog("Boot protocol: non-Multiboot handoff.\n");
    }

    if (serial_is_ready()) {
        vga_write("Serial COM1 (0x3F8): ready.\n");
        serial_write("Serial COM1 (0x3F8): ready.\n");
    } else {
        vga_write("Serial COM1 (0x3F8): unavailable.\n");
    }

    /* Phase 4.3: initialize descriptor tables, PIC, and PIT with IRQs disabled. */
    gdt_init();
    klog("GDT: initialized (null, kcode=0x08, kdata=0x10).\n");

    idt_init();
    klog("IDT: initialized (exceptions 0-31, IRQs 32-47).\n");

    pic_init();
    klog("PIC: remapped (master=32-39, slave=40-47, all masked).\n");

    pit_init(PIT_DEFAULT_HZ);
    pic_unmask_irq(0U);
    klog("PIT: configured at 100 Hz (IRQ0 unmasked).\n");

#ifdef TEST_EXCEPTION_DIV0
    klog("[TEST] Triggering controlled divide-by-zero exception.\n");
    {
        volatile uint32_t num = 1U;
        volatile uint32_t den = 0U;
        volatile uint32_t q = num / den;
        (void)q;
    }
#endif

    klog("Kernel entering safe halt loop.\n");
    __asm__ volatile ("sti");

    for (;;) {
        __asm__ volatile ("hlt");
    }
}
