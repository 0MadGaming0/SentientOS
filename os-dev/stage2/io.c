#include "io.h"

#define VGA_MEM   ((volatile uint16_t *)0xB8000)
#define VGA_ATTR  0x0F00
#define VGA_COLS  80
#define VGA_ROWS  25
#define VGA_CELLS (VGA_COLS * VGA_ROWS)
#define COM1_PORT 0x3F8

static uint32_t vga_pos;

static void serial_init(void) {
    outb(COM1_PORT + 1, 0x00);
    outb(COM1_PORT + 3, 0x80);
    outb(COM1_PORT + 0, 0x03);
    outb(COM1_PORT + 1, 0x00);
    outb(COM1_PORT + 3, 0x03);
    outb(COM1_PORT + 2, 0xC7);
    outb(COM1_PORT + 4, 0x0B);
}

static void serial_putc(char c) {
    while ((inb(COM1_PORT + 5) & 0x20) == 0) {
    }
    outb(COM1_PORT, (uint8_t)c);
}

int serial_getc(void) {
    if ((inb(COM1_PORT + 5) & 0x01) == 0) {
        return -1;
    }
    return (int)inb(COM1_PORT);
}

static void vga_scroll(void) {
    uint32_t i;
    for (i = 0; i < (VGA_ROWS - 1) * VGA_COLS; i++) {
        VGA_MEM[i] = VGA_MEM[i + VGA_COLS];
    }
    for (; i < VGA_CELLS; i++) {
        VGA_MEM[i] = (uint16_t)(VGA_ATTR | ' ');
    }
    vga_pos = (VGA_ROWS - 1) * VGA_COLS;
}

void io_init(void) {
    vga_pos = 0;
    serial_init();
}

void clear_screen(void) {
    uint32_t i;
    for (i = 0; i < VGA_CELLS; i++) {
        VGA_MEM[i] = (uint16_t)(VGA_ATTR | ' ');
    }
    vga_pos = 0;
}

void putc(char c) {
    serial_putc(c);
    if (c == '\n') {
        vga_pos += VGA_COLS - (vga_pos % VGA_COLS);
        if (vga_pos >= VGA_CELLS) {
            vga_scroll();
        }
        return;
    }
    if (c == '\r') {
        vga_pos -= (vga_pos % VGA_COLS);
        return;
    }
    if (vga_pos >= VGA_CELLS) {
        vga_scroll();
    }
    VGA_MEM[vga_pos++] = (uint16_t)(VGA_ATTR | (uint8_t)c);
}

void puts(const char *s) {
    while (*s) {
        putc(*s++);
    }
}

void print_hex8(uint8_t v) {
    static const char hex[] = "0123456789ABCDEF";
    putc(hex[(v >> 4) & 0x0F]);
    putc(hex[v & 0x0F]);
}

void print_hex32(uint32_t v) {
    static const char hex[] = "0123456789ABCDEF";
    int shift;
    for (shift = 28; shift >= 0; shift -= 4) {
        putc(hex[(v >> shift) & 0x0F]);
    }
}
