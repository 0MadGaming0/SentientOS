#include "pit.h"
#include "serial.h"
#include "vga.h"

#define PIT_CHANNEL0 0x40U
#define PIT_COMMAND  0x43U

static volatile uint32_t g_ticks = 0U;

static inline void outb(uint16_t port, uint8_t value)
{
    __asm__ volatile ("outb %0, %1" : : "a"(value), "Nd"(port));
}

void pit_init(uint32_t frequency_hz)
{
    uint32_t divisor;
    if (frequency_hz == 0U || frequency_hz > PIT_BASE_HZ) {
        frequency_hz = PIT_DEFAULT_HZ;
    }
    divisor = PIT_BASE_HZ / frequency_hz;
    if (divisor == 0U) {
        divisor = 1U;
    }
    if (divisor > 0xFFFFU) {
        divisor = 0xFFFFU;
    }

    /* Channel 0, access lo/hi byte, mode 3 (square wave generator). */
    outb(PIT_COMMAND, 0x36U);
    outb(PIT_CHANNEL0, (uint8_t)(divisor & 0xFFU));
    outb(PIT_CHANNEL0, (uint8_t)((divisor >> 8) & 0xFFU));
    g_ticks = 0U;
}

void pit_on_tick(void)
{
    g_ticks++;
    /* Log only bounded milestones so serial/VGA output is never flooded. */
    if (g_ticks == 1U) {
        serial_write("PIT tick=1\n");
    } else if (g_ticks == 25U) {
        serial_write("PIT tick=25\n");
        vga_write("PIT timer active (25 ticks observed).\n");
    }
}

uint32_t pit_ticks(void)
{
    uint32_t flags;
    uint32_t snap;
    __asm__ volatile ("pushfl; popl %0; cli" : "=r"(flags) : : "memory");
    snap = g_ticks;
    __asm__ volatile ("pushl %0; popfl" : : "r"(flags) : "memory", "cc");
    return snap;
}
