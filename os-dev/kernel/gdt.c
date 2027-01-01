#include "gdt.h"

struct gdt_entry {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_middle;
    uint8_t  access;
    uint8_t  granularity;
    uint8_t  base_high;
} __attribute__((packed));

struct gdt_ptr {
    uint16_t limit;
    uint32_t base;
} __attribute__((packed));

extern void gdt_flush(uint32_t gdt_ptr_addr);

static struct gdt_entry g_gdt[3];
static struct gdt_ptr   g_gdt_ptr;

static void gdt_set_gate(int idx, uint32_t base, uint32_t limit, uint8_t access, uint8_t gran)
{
    g_gdt[idx].base_low    = (uint16_t)(base & 0xFFFFU);
    g_gdt[idx].base_middle = (uint8_t)((base >> 16) & 0xFFU);
    g_gdt[idx].base_high   = (uint8_t)((base >> 24) & 0xFFU);

    g_gdt[idx].limit_low   = (uint16_t)(limit & 0xFFFFU);
    g_gdt[idx].granularity = (uint8_t)(((limit >> 16) & 0x0FU) | (gran & 0xF0U));
    g_gdt[idx].access      = access;
}

void gdt_init(void)
{
    g_gdt_ptr.limit = (uint16_t)(sizeof(g_gdt) - 1U);
    g_gdt_ptr.base  = (uint32_t)&g_gdt;

    /* 0x00: Null descriptor */
    gdt_set_gate(0, 0x00000000U, 0x00000000U, 0x00U, 0x00U);
    /* 0x08: Kernel code (Ring 0, RX, 4 KiB granularity, 32-bit flat 4 GiB) */
    gdt_set_gate(1, 0x00000000U, 0x000FFFFFU, 0x9AU, 0xCFU);
    /* 0x10: Kernel data (Ring 0, RW, 4 KiB granularity, 32-bit flat 4 GiB) */
    gdt_set_gate(2, 0x00000000U, 0x000FFFFFU, 0x92U, 0xCFU);

    gdt_flush((uint32_t)&g_gdt_ptr);
}
